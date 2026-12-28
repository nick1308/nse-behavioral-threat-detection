"""Phase 5 account investigation API. Existing dashboard routes remain compatible."""

from contextlib import contextmanager
from datetime import datetime, timedelta
import hmac
import os
from pathlib import Path
from threading import Lock, RLock
from typing import Annotated, Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from threat_detection.api.risk_store import Capacity, Conflict, RiskStore
from threat_detection.detection.order_check import OrderReply
from threat_detection.detection.risk import Confirmation, MODEL, POLICY, shared_model
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS
from threat_detection.ingestion.simulation.session_demo import walkthrough
from threat_detection.ingestion.simulation import order_demo


class CaseUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=1)
    status: Literal["open", "investigating", "legitimate", "escalated", "resolved"]
    note: str = Field(min_length=1, max_length=500)


class Workspace:
    """A durable scoring store plus a replaceable process-local simulation."""

    def __init__(self, path, confirmations=(), model_provider=shared_model):
        self.store = RiskStore(path)
        self.demo = RiskStore(":memory:")
        self.model_provider = model_provider
        self.confirmations = confirmations
        self.demo_lock = RLock()
        self.replay_lock = Lock()
        self.preset = None
        self.generation = uuid4().hex
        self.ready = False

    def model(self):
        model = self.model_provider()
        self.ready = True
        return model

    @contextmanager
    def read(self, demo, generation=None):
        if demo:
            with self.demo_lock:
                if generation is not None and generation != self.generation:
                    raise Conflict("Demo replaced. Refresh and select the case again")
                yield self.demo
        else:
            yield self.store

    def replay(self, preset, *, if_empty=False, generation=None):
        if not self.replay_lock.acquire(blocking=False):
            raise Conflict("A demo is already running")
        try:
            with self.read(True, generation) as current:
                if if_empty and self.preset is not None:
                    return {"preset": self.preset, "policy": POLICY, "model": MODEL, **current.summary()}
            model = self.model()
            fresh = RiskStore(":memory:")
            try:
                batch = []
                if preset == "orders":
                    stream = list(order_demo.submissions())
                elif preset == "session":
                    stream = walkthrough()
                else:
                    stream = BrokerageEventSource(PRESETS[preset]).observations()
                for event in stream:
                    batch.append(event)
                    if len(batch) == 2048:
                        fresh.submit(batch, model)
                        batch = []
                if batch:
                    fresh.submit(batch, model)
                if preset == "orders":
                    orders = {event.event_id: event for event in stream}
                    for ticket, answer, received in order_demo.statements():
                        reply = OrderReply(reference=f"demo-{ticket}-{answer}", order=orders[ticket],
                                           channel="registered_callback", outcome=answer,
                                           observed_at=received - timedelta(seconds=10))
                        fresh.record_reply(reply, clock=received)
                summary = fresh.summary()
            except Exception:
                fresh.close()
                raise
            with self.demo_lock:
                # An editor may still be looking at the old generation. Never
                # acknowledge a successful edit while its replacement is building.
                self.demo.close()
                self.demo = fresh
                self.preset = preset
                self.generation = uuid4().hex
            return {"preset": preset, "policy": POLICY, "model": MODEL, **summary}
        finally:
            self.replay_lock.release()


_workspace = None
_init = Lock()


def load_confirmations():
    """Read operator configuration once. Reject ambiguous or conflicting approvals."""
    path = os.environ.get("THREAT_DETECTION_CONFIRMATIONS_FILE")
    raw = os.environ.get("THREAT_DETECTION_CONFIRMATIONS")
    try:
        if path is not None:
            if raw is not None or not path.strip():
                raise ValueError("Choose one source")
            with Path(path).open("rb") as stream:
                raw = stream.read(1_048_577)
            if len(raw) > 1_048_576:
                raise ValueError("Approval file too large")
            raw = raw.decode("utf-8-sig")
        grants = TypeAdapter(tuple[Confirmation, ...]).validate_json("[]" if raw is None else raw)
        references = set()
        latest = {}
        for grant in sorted(grants, key=lambda g: g.valid_from):
            scope = (grant.account_id, grant.session_id, grant.device_id, grant.kind)
            if grant.reference in references or not all(s.strip() for s in (*scope, grant.reference)):
                raise ValueError("Invalid identity or duplicate reference")
            if scope in latest and grant.valid_from < latest[scope]:
                raise ValueError("Conflicting approval intervals")
            references.add(grant.reference)
            latest[scope] = grant.valid_until
        return grants
    except (OSError, ValueError):
        raise HTTPException(503, "Invalid server confirmation configuration") from None


def workspace():
    global _workspace
    with _init:
        if _workspace is None:
            confirmations = load_confirmations()
            path = os.environ.get("THREAT_DETECTION_DB_PATH", "data/events.sqlite3")
            _workspace = Workspace(path, confirmations)
        return _workspace


def _access(authorization: str | None = Header(default=None)):
    key = os.environ.get("THREAT_DETECTION_API_KEY", "").strip()
    if key:
        scheme, _, provided = (authorization or "").partition(" ")
        if scheme.lower() != "bearer" or not hmac.compare_digest(provided.encode(), key.encode()):
            raise HTTPException(401, "Bearer authorization required", headers={"WWW-Authenticate": "Bearer"})


@contextmanager
def _errors():
    try:
        yield
    except Conflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except Capacity as exc:
        raise HTTPException(503, str(exc)) from exc
    except KeyError as exc:
        raise HTTPException(404, "Unknown case") from exc
    except (ValueError, OverflowError) as exc:
        raise HTTPException(422, "Invalid event or decision") from exc


def _provider_access(authorization: str | None = Header(default=None)):
    key = os.environ.get("THREAT_DETECTION_VERIFIER_KEY", "").strip()
    analyst = os.environ.get("THREAT_DETECTION_API_KEY", "").strip()
    if (not analyst or len(key) < 32 or not key.isascii() or not key.isprintable()
            or " " in key or key == analyst):
        raise HTTPException(503, "Order response provider disabled")
    scheme, _, provided = (authorization or "").partition(" ")
    if scheme.lower() != "bearer" or not hmac.compare_digest(provided.encode(), key.encode()):
        raise HTTPException(401, "Provider authorization required", headers={"WWW-Authenticate": "Bearer"})


def risk_router(normalize_source):
    routes = APIRouter()
    router = APIRouter(prefix="/v2", tags=["Account risk"], dependencies=[Depends(_access)])

    @routes.post("/v2/provider/order-responses", dependencies=[Depends(_provider_access)])
    def record_response(reply: OrderReply):
        """Submitted workspace only. The service sets receipt time."""
        with _errors():
            return workspace().store.record_reply(reply)

    @router.get("/order-check")
    def order_check(account: str = Query(min_length=1, max_length=256),
                    event: str = Query(min_length=1, max_length=256), demo: bool = False,
                    generation: str | None = None):
        with _errors(), workspace().read(demo, generation) as store:
            try:
                return store.order_check(account, event)
            except KeyError:
                raise HTTPException(404, "Order unavailable") from None

    @router.get("/summary")
    def summary(demo: bool = False):
        w = workspace()
        with w.read(demo) as store:
            return {"workspace": "demo" if demo else "submitted", "preset": w.preset if demo else None,
                    "policy": POLICY, "model": MODEL, "model_ready": w.ready,
                    "generation": w.generation if demo else None, **store.summary()}

    @router.get("/overview")
    def overview(demo: bool = False):
        w = workspace()
        with w.read(demo) as store:
            return {"workspace": "demo" if demo else "submitted", "preset": w.preset if demo else None,
                    "generation": w.generation if demo else None, "model_ready": w.ready,
                    "model": MODEL, "policy": POLICY, **store.overview()}

    @router.post("/model/prepare")
    def prepare():
        model = workspace().model()
        return {"model": MODEL, "policy": POLICY, "model_ready": True,
                "calibration_days": model.calibration["days"],
                "review_cutoff": model.limits["with_forest"]}

    @router.post("/score")
    def score(event: NormalizedEvent):
        w = workspace()
        with _errors():
            return w.store.submit([event], w.model(), w.confirmations)[0]

    @router.post("/score/source")
    def mapped(source_event: dict, authorization: str | None = Header(default=None)):
        return score(normalize_source(source_event, authorization))

    @router.post("/score/batch")
    def score_batch(events: Annotated[list[NormalizedEvent], Field(min_length=1, max_length=512)]):
        """Order one arrival window atomically. Return decisions in caller order."""
        w = workspace()
        with _errors():
            positions = sorted(range(len(events)), key=lambda i: datetime.fromisoformat(events[i].timestamp))
            ordered = [events[i] for i in positions]
            decisions = w.store.submit(ordered, w.model(), w.confirmations)
            by_position = dict(zip(positions, decisions, strict=True))
            return [by_position[i] for i in range(len(events))]

    @router.post("/demo/replay")
    def replay(preset: Literal["development", "demo", "stress", "session", "broker", "orders"] = "development",
               if_empty: bool = False, generation: str | None = None):
        with _errors():
            return workspace().replay(preset, if_empty=if_empty, generation=generation)

    @router.get("/accounts")
    def accounts(demo: bool = False, limit: int = Query(100, ge=1, le=500),
                 offset: int = Query(0, ge=0), search: str = Query("", max_length=256),
                 pending: bool = False, generation: str | None = None):
        with _errors(), workspace().read(demo, generation) as store:
            return store.account_page(limit, offset, search=search, pending=pending)

    @router.get("/events")
    def events(demo: bool = False, limit: int = Query(100, ge=1, le=500),
               offset: int = Query(0, ge=0), account: str | None = None,
               search: str = Query("", max_length=256), day: str | None = None,
               alerts: bool = False, generation: str | None = None, disputed: bool = False,
               session_filter: Literal["volume", "sequence"] | None = None):
        with _errors(), workspace().read(demo, generation) as store:
            return store.event_page(limit, offset, account=account, search=search, day=day,
                                    alerts=alerts, session_filter=session_filter, disputed=disputed)

    @router.get("/accounts/{account_id}/events")
    def timeline(account_id: str, demo: bool = False, limit: int = Query(100, ge=1, le=500),
                 offset: int = Query(0, ge=0)):
        with workspace().read(demo) as store:
            return {"events": store.timeline(account_id, limit, offset)}

    @router.get("/cases")
    def cases(status: Literal["open", "investigating", "legitimate", "escalated", "resolved", "pending"] | None = None,
              demo: bool = False, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0),
              search: str = Query("", max_length=256), account: str | None = None,
              pattern: Literal["account_takeover", "api_abuse", "automated_trading"] | None = None,
              newest: bool = False, generation: str | None = None):
        with _errors(), workspace().read(demo, generation) as store:
            return store.case_page(status, limit, offset, search=search, pattern=pattern,
                                   account=account, newest=newest)

    @router.get("/cases/{case_id}")
    def case(case_id: int, demo: bool = False, generation: str | None = None):
        with _errors(), workspace().read(demo, generation) as store:
            return store.case(case_id)

    @router.patch("/cases/{case_id}")
    def update(case_id: int, action: CaseUpdate, demo: bool = False, generation: str | None = None):
        w = workspace()
        with _errors(), w.read(demo, generation) as store:
            if demo and w.replay_lock.locked():
                raise Conflict("A new demo is being prepared. Refresh before saving")
            return store.update(case_id, action.status, action.note, action.revision)

    routes.include_router(router)
    return routes
