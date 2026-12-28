"""Transactional risk processing. SQLite is the source of truth across workers."""

from dataclasses import asdict, replace
from datetime import datetime, timezone
from hashlib import sha256
import json
from math import isclose
from pathlib import Path
import sqlite3
from threading import RLock

from threat_detection.detection.review import priority
from threat_detection.detection.order_check import OrderReply, describe
from threat_detection.detection.risk import Confirmation, assess
from threat_detection.features.behaviour import BehaviourHistory, IST
from threat_detection.features.checkpoint import decode, encode
from threat_detection.ingestion.schema import NormalizedEvent


class Conflict(ValueError):
    """The event or analyst action conflicts with committed state."""


class Capacity(RuntimeError):
    """Stop before discarding a profile or missing a duplicate."""


def _json(value):
    return json.dumps(value, separators=(",", ":"), allow_nan=False, sort_keys=True)


def _digest(event):
    return sha256(_json(event.model_dump(exclude_none=True)).encode()).hexdigest()


class RiskStore:
    """A bounded local workspace with a single ordered input stream."""

    def __init__(self, path, *, max_accounts=5000, max_events=150000, max_cases=20000):
        if min(max_accounts, max_events, max_cases) <= 0:
            raise ValueError("Limits must be positive")
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.max_accounts = max_accounts
        self.max_events = max_events
        self.max_cases = max_cases
        self.lock = RLock()
        self._activity_cache = None
        self.db = sqlite3.connect(path, timeout=20, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS risk_accounts (
                account TEXT PRIMARY KEY, state TEXT NOT NULL, last_at TEXT NOT NULL,
                event_count INTEGER NOT NULL, last_score REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS risk_peers (
                symbol TEXT, account TEXT, amount REAL NOT NULL, PRIMARY KEY (symbol, account)
            );
            CREATE TABLE IF NOT EXISTS risk_events (
                seq INTEGER PRIMARY KEY, account TEXT, event TEXT,
                at TEXT NOT NULL, digest TEXT NOT NULL, result TEXT NOT NULL,
                UNIQUE(account, event)
            );
            CREATE INDEX IF NOT EXISTS risk_timeline ON risk_events(account, seq DESC);
            CREATE TABLE IF NOT EXISTS risk_cases (
                id INTEGER PRIMARY KEY, account TEXT, day TEXT, status TEXT NOT NULL,
                peak REAL NOT NULL, peak_record TEXT NOT NULL, alerts INTEGER NOT NULL,
                first_at TEXT NOT NULL, last_at TEXT NOT NULL, revision INTEGER NOT NULL,
                UNIQUE(account, day)
            );
            CREATE TABLE IF NOT EXISTS risk_actions (
                id INTEGER PRIMARY KEY, case_id INTEGER, status TEXT, note TEXT,
                at TEXT, revision INTEGER, UNIQUE(case_id, revision)
            );
            CREATE INDEX IF NOT EXISTS risk_case_account ON risk_cases(account, status);
            CREATE TABLE IF NOT EXISTS order_replies (
                reference TEXT PRIMARY KEY, account TEXT NOT NULL, event TEXT NOT NULL,
                digest TEXT NOT NULL, channel TEXT NOT NULL, outcome TEXT NOT NULL,
                observed_at TEXT NOT NULL, received_at TEXT NOT NULL, terms TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS reply_order ON order_replies(account,event,outcome);
        """)

    def close(self):
        with self.lock:
            self.db.close()

    def record_reply(self, reply: OrderReply, *, clock=None):
        """Append after scoring. The HTTP caller cannot supply the receipt clock."""
        order = reply.order
        key = order.account_id, order.event_id
        digest = _digest(order)
        observed = reply.observed_at.astimezone(timezone.utc)
        values = (*key, digest, reply.channel, reply.outcome, observed.isoformat())
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            now = datetime.now(timezone.utc) if clock is None else clock
            if observed > now:
                raise ValueError("Response has not occurred")
            original = self.db.execute("SELECT digest FROM risk_events WHERE account=? AND event=?", key).fetchone()
            if not original or original[0] != digest:
                raise Conflict("No exact stored order match")
            prior = self.db.execute(
                "SELECT account,event,digest,channel,outcome,observed_at FROM order_replies WHERE reference=?",
                (reply.reference,)).fetchone()
            if prior:
                if tuple(prior) != values:
                    raise Conflict("Provider reference already used")
                return {"duplicate": True}
            count = self.db.execute(
                "SELECT count(*) FROM order_replies WHERE account=? AND event=?", key).fetchone()[0]
            if count >= 32:
                raise Capacity("Order response limit reached")
            terms = order.model_dump(include={"symbol", "order_type", "quantity", "price", "order_value"},
                                     exclude_none=True)
            self.db.execute("INSERT INTO order_replies VALUES(?,?,?,?,?,?,?,?,?)",
                            (reply.reference, *values, now.astimezone(timezone.utc).isoformat(), _json(terms)))
            return {"duplicate": False}

    def order_check(self, account, event, *, as_of=None):
        with self.lock:
            anchor = self.db.execute(
                "SELECT at,json_extract(result,'$.event_type') FROM risk_events WHERE account=? AND event=?",
                (account, event)).fetchone()
            now = datetime.now(timezone.utc) if as_of is None else as_of
            if not anchor or anchor[1] != "ORDER" or datetime.fromisoformat(anchor[0]) > now:
                raise KeyError("Unknown order at this time")
            rows = self.db.execute(
                "SELECT reference,channel,outcome,observed_at,received_at,terms FROM order_replies "
                "WHERE account=? AND event=? ORDER BY received_at,rowid", (account, event))
            return describe(rows, now)

    def submit(self, events: list[NormalizedEvent], model, confirmations: tuple[Confirmation, ...] = ()):
        """Commit each batch atomically, including deduplication and case changes."""
        if not 1 <= len(events) <= 2048:
            raise ValueError("Expected 1 to 2048 events")
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            for event in events:
                for value in event.model_dump().values():
                    if isinstance(value, str) and len(value) > 256:
                        raise ValueError("Event text exceeds 256 characters")
                if not all(x.strip() for x in (event.account_id, event.session_id, event.event_id)):
                    raise ValueError("Non-empty event, account and session IDs required")
                if event.quantity and event.quantity > 10**12:
                    raise ValueError("Quantity exceeds supported range")
                if any(v is not None and not 0.0001 <= v <= 10**18
                       for v in (event.price, event.order_value)):
                    raise ValueError("Amount outside supported range")
                if event.event_type == "ORDER" and event.quantity and event.price:
                    computed = event.quantity * event.price
                    if computed > 10**18 or (event.order_value is not None and not isclose(
                            computed, event.order_value, rel_tol=1e-14, abs_tol=0.005)):
                        raise ValueError("Invalid or inconsistent order value")
            return self._submit(events, model, confirmations)

    def _submit(self, events, model, confirmations):
        history = BehaviourHistory()
        latest = self.db.execute("SELECT at FROM risk_events ORDER BY seq DESC LIMIT 1").fetchone()
        if latest:
            history.last_at = datetime.fromisoformat(latest["at"])
        results = []
        pending = {}
        counts = {}
        times = {}
        changes = {}
        for event in events:
            key = event.account_id, event.event_id
            account = event.account_id
            digest = _digest(event)
            if key in pending:
                if digest != pending[key][0]:
                    raise Conflict("Event ID reused with different data")
                results.append(key)
                continue
            prior = self.db.execute(
                "SELECT digest, result FROM risk_events WHERE account=? AND event=?", key
            ).fetchone()
            if prior:
                if prior["digest"] != digest:
                    raise Conflict("Event ID reused with different data")
                results.append({**json.loads(prior["result"]), "duplicate": True})
                continue
            if account not in counts:
                row = self.db.execute(
                    "SELECT state,event_count FROM risk_accounts WHERE account=?", (account,)
                ).fetchone()
                if row:
                    history.accounts[account] = decode(row["state"])
                counts[account] = row["event_count"] if row else 0
            if event.event_type == "ORDER" and event.symbol and event.symbol not in history.peers:
                history.peers[event.symbol] = dict(self.db.execute(
                    "SELECT account,amount FROM risk_peers WHERE symbol=?", (event.symbol,)
                ).fetchall())
            if history.last_at and datetime.fromisoformat(event.timestamp) < history.last_at:
                raise Conflict("Late event rejected. Replay in chronological order")
            evidence = history.observe(event)
            state = history.accounts[account]
            session = state.sessions.observe(event, history.last_at, state.logins.get(event.session_id),
                                             evidence.value if evidence else None)
            if event.event_type == "ORDER" and event.symbol and evidence:
                changes[event.symbol, account] = evidence.value
            counts[account] += 1
            times[account] = history.last_at.isoformat()
            pending[key] = (digest, event, evidence, session)
            results.append(key)
        if not pending:
            return results
        features = [entry[2] for entry in pending.values()]
        decisions = model.score_evidence(features)["with_forest"]
        committed = {}
        last_scores = {}
        for (key, (digest, event, evidence, session)), baseline in zip(pending.items(), decisions, strict=True):
            decision = assess(event, evidence, baseline, confirmations)
            at = datetime.fromisoformat(event.timestamp).astimezone(IST)
            record = dict(account_id=event.account_id, event_id=event.event_id,
                          event_type=event.event_type, timestamp=event.timestamp,
                          review=decision.review, **asdict(decision))
            if session is not None:
                record["session_evidence"] = session
            if event.broker is not None:
                context = event.broker.model_dump(exclude_none=True)
                if event.event_type == "API_REQUEST":
                    context["status_code"] = event.status_code
                if event.event_type == "LOGIN":
                    context["auth_method"] = event.auth_method
                record["broker_observation"] = context
            if baseline.trace is not None:
                trace = baseline.trace
                # Hold the cutoff and the operator context fixed, including policy overrides.
                unassisted = replace(baseline, score=priority(trace.correlated, trace.cutoff))
                without = assess(event, evidence, unassisted, confirmations)
                record["trace"] = dict(asdict(trace), without_forest=without.risk_score)
            if event.event_type == "ORDER" and event.symbol:
                record["symbol"] = event.symbol
            record["case_id"] = self._alert(record, at) if decision.review else None
            self.db.execute(
                "INSERT INTO risk_events(account,event,at,digest,result) VALUES(?,?,?,?,?)",
                (*key, at.isoformat(), digest, _json(record)))
            committed[key] = record
            last_scores[event.account_id] = decision.risk_score
        for account, state in history.accounts.items():
            blob = encode(state)
            if (len(blob) > 500000 or len(state.devices) > 256 or len(state.clients) > 64
                    or len(state.logins) > 128 or len(state.cancels) > 128):
                raise Capacity("Account history limit reached")
            self.db.execute("INSERT OR REPLACE INTO risk_accounts VALUES(?,?,?,?,?)",
                            (account, blob, times[account], counts[account], last_scores[account]))
        self.db.executemany("INSERT OR REPLACE INTO risk_peers VALUES(?,?,?)",
                            [(s, a, v) for (s, a), v in changes.items()])
        for table, limit in (("risk_accounts", self.max_accounts), ("risk_events", self.max_events),
                             ("risk_cases", self.max_cases), ("risk_peers", 100000)):
            if self.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] > limit:
                raise Capacity(f"{table} limit reached. Archive this workspace before continuing")
        output = []
        seen = set()
        for result in results:
            if isinstance(result, tuple):
                output.append({**committed[result], "duplicate": result in seen})
                seen.add(result)
            else:
                output.append(result)
        return output

    def _alert(self, record, at):
        account, day = record["account_id"], at.date().isoformat()
        timestamp = at.isoformat()
        row = self.db.execute("SELECT * FROM risk_cases WHERE account=? AND day=?",
                              (account, day)).fetchone()
        score = record["risk_score"]
        if row is None:
            cursor = self.db.execute(
                "INSERT INTO risk_cases(account,day,status,peak,peak_record,alerts,first_at,last_at,revision) "
                "VALUES(?,?,'open',?,?,1,?,?,1)", (account, day, score, _json(record), timestamp, timestamp))
            case_id = cursor.lastrowid
            self._action(case_id, "open", "First alert", 1)
            return case_id
        case_id = row["id"]
        peak = _json(record) if score > row["peak"] else row["peak_record"]
        revision = row["revision"] + 1
        status = row["status"]
        if status in ("legitimate", "resolved"):
            status = "open"
            self._action(case_id, status, "New alert after closure", revision)
        self.db.execute(
            "UPDATE risk_cases SET status=?,peak=?,peak_record=?,alerts=alerts+1,last_at=?,revision=? WHERE id=?",
            (status, max(score, row["peak"]), peak, timestamp, revision, case_id))
        return case_id

    def _action(self, case_id, status, note, revision):
        self.db.execute(
            "INSERT INTO risk_actions(case_id,status,note,at,revision) VALUES(?,?,?,?,?)",
            (case_id, status, note, datetime.now(timezone.utc).isoformat(), revision))

    def update(self, case_id, status, note, revision):
        with self.lock, self.db:
            self.db.execute("BEGIN IMMEDIATE")
            row = self.db.execute("SELECT * FROM risk_cases WHERE id=?", (case_id,)).fetchone()
            if not row:
                raise KeyError(case_id)
            if row["revision"] != revision:
                raise Conflict("Case changed. Refresh before recording a decision")
            if status not in ("open", "investigating", "escalated", "legitimate", "resolved"):
                raise ValueError("Unknown status")
            if not note.strip() or len(note) > 500:
                raise ValueError("Provide a decision note up to 500 characters")
            if status == row["status"]:
                raise Conflict("Case already has this status")
            if self.db.execute("SELECT COUNT(*) FROM risk_actions WHERE case_id=?", (case_id,)).fetchone()[0] >= 100:
                raise Capacity("Case action limit reached")
            self._action(case_id, status, note.strip(), revision + 1)
            self.db.execute("UPDATE risk_cases SET status=?,revision=revision+1 WHERE id=?", (status, case_id))
            return self.case(case_id)

    @staticmethod
    def _case_record(row):
        item = dict(row)
        item["peak_record"] = json.loads(item["peak_record"])
        return item

    def case(self, case_id):
        with self.lock:
            row = self.db.execute("SELECT * FROM risk_cases WHERE id=?", (case_id,)).fetchone()
            if not row:
                raise KeyError(case_id)
            item = self._case_record(row)
            item["actions"] = [dict(r) for r in self.db.execute(
                "SELECT status,note,at,revision FROM risk_actions WHERE case_id=? ORDER BY id", (case_id,))]
            return item

    def _page(self, query, args, ordering, limit, offset):
        # Query and ordering are internal constants. All user values are bound.
        with self.lock, self.db:
            self.db.execute("BEGIN")
            total = self.db.execute(f"SELECT count(*) FROM ({query})", args).fetchone()[0]
            rows = self.db.execute(f"{query} ORDER BY {ordering} LIMIT ? OFFSET ?",
                                   (*args, limit, offset)).fetchall()
            return total, rows

    def case_page(self, status=None, limit=100, offset=0, *, search="", pattern=None,
                  account=None, newest=False):
        query = """
            SELECT * FROM risk_cases
            WHERE (? IS NULL OR status=? OR
                   (?='pending' AND status IN ('open','investigating','escalated')))
            AND (? IS NULL OR json_extract(peak_record, '$.pattern')=?)
            AND (? IS NULL OR account=?)
            AND (instr(lower(account),lower(?)) OR CAST(id AS TEXT)=?)
        """
        order = "last_at DESC, id DESC" if newest else "peak DESC, first_at, account"
        total, rows = self._page(query, (status, status, status, pattern, pattern, account,
                                         account, search, search), order, limit, offset)
        return {"total": total, "cases": [self._case_record(r) for r in rows]}

    def cases(self, status=None, limit=100, offset=0):
        return self.case_page(status, limit, offset)["cases"]

    def account_page(self, limit=100, offset=0, *, search="", pending=False):
        query = """
            SELECT a.account, a.last_at, a.event_count, a.last_score,
                   COUNT(c.id) AS pending_cases, COALESCE(MAX(c.peak),0) AS priority
            FROM risk_accounts a LEFT JOIN risk_cases c ON a.account=c.account
            AND c.status IN ('open','investigating','escalated')
            WHERE instr(lower(a.account), lower(?))
            GROUP BY a.account HAVING ?=0 OR COUNT(c.id)>0
        """
        total, rows = self._page(query, (search, pending), "priority DESC, a.last_at DESC, a.account",
                                 limit, offset)
        return {"total": total, "accounts": [dict(r) for r in rows]}

    def accounts(self, limit=100, offset=0):
        return self.account_page(limit, offset)["accounts"]

    def event_page(self, limit, offset, *, account=None, search="", day=None, alerts=False, session_filter=None,
                   disputed=False):
        clauses, args = [], []
        for key, text in ((account, "account=?"), (day, "substr(at,1,10)=?"),
                          (search or None, "instr(lower(account),lower(?))")):
            if key is not None:
                clauses.append(text)
                args.append(key)
        if alerts:
            clauses.append("json_extract(result,'$.review')=1")
        if disputed:
            clauses.append("EXISTS (SELECT 1 FROM order_replies r WHERE r.account=risk_events.account "
                           "AND r.event=risk_events.event AND r.outcome='disputed')")
        if session_filter:
            paths = {"sequence": "$.session_evidence.sequence_signal", "volume": "$.session_evidence.volume_signal"}
            clauses.append("json_extract(result,?)=1")
            args.append(paths[session_filter])
        query = "SELECT result FROM risk_events"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        total, rows = self._page(query, args, "seq DESC", limit, offset)
        return {"total": total, "events": [json.loads(r[0]) for r in rows]}

    def overview(self):
        """Read one snapshot. Event rows are immutable, case statuses are not."""
        with self.lock, self.db:
            self.db.execute("BEGIN")
            totals = self.summary()
            pending = dict(self.db.execute(
                "SELECT day, COUNT(*) FROM risk_cases WHERE status IN ('open','investigating','escalated') "
                "GROUP BY day"))
            if self._activity_cache is None or self._activity_cache[0] != totals["events"]:
                days = [dict(r) for r in self.db.execute("""
                    SELECT substr(at,1,10) AS day, COUNT(*) AS events,
                           COUNT(DISTINCT account) AS accounts,
                           SUM(json_extract(result,'$.review')) AS alerts
                    FROM risk_events GROUP BY day ORDER BY day
                """)]
                patterns = dict(self.db.execute("""
                    SELECT json_extract(result,'$.pattern'), COUNT(*) FROM risk_events
                    WHERE json_extract(result,'$.review')=1 GROUP BY 1
                """))
                self._activity_cache = totals["events"], days, patterns
            _, days, patterns = self._activity_cache
            return {**totals, "pending_cases": sum(pending.values()), "pending_by_day": pending,
                    "days": days, "patterns": patterns}

    def timeline(self, account, limit=100, offset=0):
        with self.lock:
            return [json.loads(r[0]) for r in self.db.execute(
                "SELECT result FROM risk_events WHERE account=? ORDER BY seq DESC LIMIT ? OFFSET ?",
                (account, limit, offset))]

    def summary(self):
        with self.lock:
            return dict(self.db.execute("""
                  SELECT (SELECT COUNT(*) FROM order_replies) AS order_responses,
                         (SELECT COUNT(*) FROM (SELECT DISTINCT account,event FROM order_replies
                          WHERE outcome='disputed')) AS disputed_orders,
                         (SELECT COUNT(*) FROM risk_accounts) AS accounts,
                       (SELECT COUNT(*) FROM risk_events) AS events,
                       COUNT(*) AS cases, COALESCE(SUM(alerts),0) AS alerts,
                       COALESCE(SUM(revision),0) AS revisions,
                       COUNT(DISTINCT CASE WHEN status IN ('open','investigating','escalated')
                             THEN account END) AS pending_accounts
                FROM risk_cases
                """).fetchone())
