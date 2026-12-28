# Phase 4 | Order verification and customer disputes

**Decision.** Keep review-5.1 as the behavioural detector. Surface separately
reported disputes in Sentinel, even on a low-priority order. The service
can receive a statement from a separately authenticated provider. No broker
or customer contact system is connected. The demo uses fixed responses.

## Two-minute demonstration

Start the local service in PowerShell from the repository root after the
[normal setup](../README.md#setup).

```powershell
.\.venv\Scripts\python.exe -m uvicorn threat_detection.api.main:app --app-dir src --host 127.0.0.1 --port 8000
```

1. Open [Sentinel](http://127.0.0.1:8000/) and choose **Simulation**.
   Click **Run simulation**, choose **Order verification · 5 tickets** and run.
   This replaces the shared demo and its notes. Submitted records stay separate.
2. Five orders appear in the event log. All five are for three ITC shares
   at a simulated ₹400 each, on one account in one session. Click the
   account in the row labelled **ticket-4**. The score is below the review
   threshold. The reported dispute is still visible. Compare the reported
   and received times in IST. The reference identifies the provider statement.
3. Open **ticket-5**. The customer first recognized the order and a later
   response disputed it. Both records remain visible. **Conflicting** means
   human investigation is required. The system keeps the dispute visible.
4. Compare **ticket-2**. A confirmation of that particular order leaves
   tickets 4 and 5 untouched. Ticket 1 has no response. Ticket 3 has an
   inconclusive response. Neither establishes ownership.
5. Select **2 orders with disputes** to isolate tickets 4 and 5. **Refresh
   responses** reloads an open order. These flags are separate from model
   cases. They stay visible even after a case decision. The prototype has
   no dispute-resolution or broker enforcement workflow.

**What to say.** “We measure unusual behaviour at submission time. Later,
a customer can dispute an individual order through a separate channel.
We retain both facts and the times we learned them. Even a low-scoring
order can deserve investigation. The model gets no credit for a customer's
later report.”

## Which parts come from broker practice?

| Source | Evidence and boundary | Sentinel decision |
|---|---|---|
| [SEBI circular on unauthorized trading](https://www.sebi.gov.in/legal/circulars/mar-2018/circular-on-prevention-of-unauthorised-trading-by-stock-brokers-_38365.html) and [SEBI discussion of evidence, pages 9–10](https://www.sebi.gov.in/sebi_data/attachdocs/may-2025/1747735502773_1.pdf#page=10) | Examples of order evidence include call recordings, electronic instructions and internet logs. | Retain the original submission fingerprint and bind each response to its exact order. A hash and a customer statement do not establish regulatory compliance. |
| [Kite order API](https://kite.trade/docs/connect/v3/orders/) and [Zerodha contract notes](https://support.zerodha.com/category/console/reports/contract-note/articles/how-to-interpret-the-contract-note) | Successful placement can precede execution or never result in a fill. Contract notes distinguish order and trade identifiers and times. | This version tracks the submitted event. A provider must map its own order identifiers to that event. We make no claim about fills or losses. |
| [NSE investor guide, page 28](https://nsearchives.nseindia.com/web/sites/default/files/inline-files/How_to_buy_and_sell_shares_in_Stock_Exchange.pdf#page=28) | Exchange notifications convey trade activity. | A notification, its delivery and a customer's answer are distinct facts. |
| [FINRA Notice 21-18](https://www.finra.org/rules-guidance/notices/21-18) and [Interactive Brokers client guidance](https://www.interactivebrokers.com/support/faq/content/best-security-practices-clients-1128472963) | FINRA reports established-number callbacks for suspicious transfers. IBKR discusses customer contact and reporting suspicious activity. | We adapted the callback concept to order disputes. These sources do not establish that Indian brokers call on each suspicious equity order. |
| [OWASP transaction authorization](https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html) | Authorization should be tied to meaningful transaction details and separated from login. | Bind the full normalized order, including side, instrument and submitted terms. The external provider must show those terms to the customer. This post-submission feature cannot authorize or block a trade. |

## Evidence flow

1. Score the original event. The existing SQLite event row stores an immutable
   decision and a digest of the validated non-null event fields.
2. A trusted provider obtains a statement independently through a registered
   callback or a separate app. It submits its reference, channel, original
   order, outcome and observation time through a distinct endpoint.
3. The service verifies the account, event and full digest, including session,
   time and submitted terms. It rejects wrong bindings, future observations,
   labels and conflicting reuse of a reference. A repeated delivery of
   the same reference and content is safe. The server sets receipt time.
4. The response log stores the digest, selected order terms, opaque
   reference, outcome, channel and both times. It does not copy the full
   event into the response log. Evidence appears only after receipt. A
   dispute remains actionable even when followed by a confirmation.
   Inconclusive evidence cannot cancel a dispute.
5. The score, case, training data, API abuse and automation paths receive
   no response input. A statement can be mistaken. Only the response view
   changes. Existing operator grants and offline simulation checks are
   separate mechanisms.

See [the wire contract](../EVENT_SCHEMA.md#order-response-provider) and
[the scoring-independent projection](../src/threat_detection/detection/order_check.py).

## Fresh workflow experiment

The [protocol](ORDER_CHECK_PROTOCOL.md) was committed at `e7e13ea`, followed
by [implementation](../src/threat_detection/evaluation/order_checks.py)
at `ea83183`. Seeds 28501–28560 produced 60 histories. Each history was
replayed six times with identical orders and different response schedules.
The 360 trials are paired replays of 60 histories. There is no malicious
class or reply sampled from a target. No `checks.jsonl` data or score was
used to construct answers. [Saved counts and input hash](order-check-results.json).

| Elapsed time | Missing | Confirmed | Inconclusive | Disputed | Conflicting |
|---|---:|---:|---:|---:|---:|
| At order | 360 | 0 | 0 | 0 | 0 |
| 2 minutes | 120 | 120 | 60 | 60 | 0 |
| 10 minutes | 60 | 60 | 60 | 120 | 60 |

All 1,080 time-specific projections agreed with the schedule. At ten
minutes the separate review list contained all 180 expected disputed or
conflicting orders and no extras. Of those, 144 were below the original
model cutoff. Each final flag appears in three schedule variants per
history. They are scripted reports, not 144 independently discovered frauds.
The same account's second order remained untouched in all 360 trials.
Stored model state, events, peer data, cases and case actions stayed
unchanged. Replayed scores matched. Tests also cover restart, concurrent
duplicate delivery, contradictory answers, wrong subjects and demo isolation.

```powershell
$env:PYTHONPATH = "src"
$env:THREAT_DETECTION_DB_PATH = ":memory:"
.\.venv\Scripts\python.exe -m threat_detection.evaluation.order_checks
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe tests/browser/run.py
```

The browser suite requires Node, Playwright and Chrome. It starts a
disposable local service.

## Limits and next test

The server checks a provider credential and order binding. It cannot
establish who answered, authenticate a real broker, prove customer intent
or decide which conflicting statement is correct. Shared credentials,
the local database and an application-level append-only interface are
prototype boundaries. The service needs a real identity and contact
provider, channel auditing, retention controls, protected transport and
a dispute handling process before real use. It sends no calls or messages.

**Next test.** Run a blinded role-play with a second person who independently
records the orders they intended before the replay. Keep their record
hidden from both scoring and the response collector until evaluation.
Compare detection before contact, response coverage, time to dispute and
wrong confirmations separately. This tests human behaviour in a controlled
setting. Real-world performance still requires independent broker outcomes.
