# Event Schema

Defines the normalized event contract accepted by the scoring API. A broker
integration must map its own event format to this contract; the current demo
source is synthetic and is not a live broker connection.

The [Phase 5 backend](docs/PHASE5.md) accepts this same contract on
`POST /v2/score` and mapped submissions on `POST /v2/score/source`.
Send events in nondecreasing timestamp order across accounts. Reusing
an account and event ID requires identical normalized data. An order
with price, quantity and value must be consistent. The service uses
the order event ID to link cancellations in the same session. Operator
confirmations are separate server configuration.

## Broker observations and independent evidence

The broker simulation adds an optional, strict `broker` object. Prior events
can omit it. The event digest still excludes absent fields. Field mappings can
forward an already structured object. A custom adapter is needed to assemble
one from multiple upstream systems.

| Field | Meaning | Constraint |
|---|---|---|
| `access_path` | Observed entry point | Required inside broker, one of app, web or api |
| `device_notice_sent` | Whether a device notice was sent | Boolean on LOGIN. Missing means unknown. Delivery and customer response are separate. |
| `retry_of` | Earlier request ID | A distinct ID on an API_REQUEST with a client and API access path. The simulator audit additionally checks prior error, account, session, client, verb and endpoint. |
| `strategy_ref` | Declared strategy pseudonym | API ORDER or CANCEL_ORDER with client ID. The simulator checks order linkage and matching declaration. |

The v2 service displays these as `broker_observation` with login method or
HTTP status where relevant. Use opaque event and strategy identifiers.
Source claims carry no authority to exempt an order. A public submission
can assert a retry link, so the score gives it no special treatment.

The optional offline `checks.jsonl` stream has a different schema.
Each record binds account, session, event, subject (device, api_client or
strategy), subject ID and outcome (confirmed, disputed or inconclusive).
`observed_at` follows or equals the triggering event time. The earliest
use time is `available_at`. `IndependentCheck.applies_to` checks that
ordering and binding for an as-of query. Outcomes are sampled with
scenario-dependent error rates and may be missing. They are solely for
testing the mechanics of evidence delivery. Keep them outside model fitting,
scoring and model acceptance. Operator confirmations remain separate.

## Order response provider

See [the walkthrough and experiment](docs/ORDER_CHECKS.md). Set a protected
analyst key in `THREAT_DETECTION_API_KEY` and a distinct random provider
key of at least 32 printable ASCII characters without spaces in
`THREAT_DETECTION_VERIFIER_KEY`. Compose forwards both. The provider route
is disabled by default. Keep keys outside Git. Never enter the provider
key in the dashboard. Use a trusted local environment for this prototype.

Submit the normalized order through scoring first. After independent
customer contact, the provider sends `POST /v2/provider/order-responses`
using its own bearer credential. Example for an already stored order follows.

```json
{
  "reference": "contact-0007",
  "channel": "registered_callback",
  "outcome": "disputed",
  "observed_at": "2026-05-12T10:04:50+05:30",
  "order": {
    "account_id": "local-01",
    "session_id": "morning",
    "event_id": "ticket-4",
    "timestamp": "2026-05-12T10:00:04+05:30",
    "event_type": "ORDER",
    "symbol": "ITC",
    "order_type": "buy",
    "quantity": 3,
    "price": 400,
    "order_value": 1200
  }
}
```

The order must match the stored normalized event including the original
timestamp string and optional fields. Provide instrument, side and value
or price and quantity. Supported channels are `registered_callback` and
`separate_app`. Outcomes are `confirmed`, `disputed` and `inconclusive`.
Use an opaque unique provider reference up to 96 characters. Exclude
contact details and recordings. Store at most 32 statements per order.
Retries return `{"duplicate":true}`. Mismatched orders and conflicting
references return 409. Invalid times and additional fields return 422.
The service sets receipt time. Writes target only the submitted workspace.

Use the analyst credential for `GET /v2/order-check?account=local-01&event=ticket-4`
and `GET /v2/events?disputed=true`. The response history shows reported
and received times. The event list preserves original scores and decisions.
The summary exposes `order_responses` and `disputed_orders` separately.
Simulation reads accept the existing demo and generation parameters.

## Optional session evidence in v2 responses

An eligible order can return `session_evidence` as an output field.
Supplying it in an input event is rejected. A successful `LOGIN` with
a nonblank device ID establishes the comparison. Orders must match the
account, session and device. A `PASSWORD_CHANGE` needs explicit success
and the same device to qualify. Preserve timestamps and event order.
An order with an unknown amount or missing device makes that window
incomplete. Prior records are never backfilled.

The evidence contains the version, seconds since login, prior window
count, historical median and threshold in INR, submitted and qualifying
order counts and values, identity context, and two experimental flags.
With fewer than five prior windows, median and threshold are null.
`GET /v2/events?session_filter=volume` selects unusual cumulative values.
`session_filter=sequence` also requires the identity and ordering checks.
`alerts=true` intersects either filter with the active review decision.
See [the rule, examples and limits](docs/SESSION_STUDY.md).

## Core event fields

| Field | Type | Notes |
|---|---|---|
| `event_id` | string | Unique per event; may use the broker's ID or a generated UUID |
| `account_id` | string | The account this event belongs to |
| `timestamp` | ISO 8601 datetime with timezone | When the event occurred; adapters should normalize to UTC |
| `event_type` | enum | One of the types below |
| `device_id` | string or null | Pseudonymous device identifier when the broker is authorized to provide one; nullable because some sources do not expose it |
| `ip_address` | string or null | Network-origin identifier when available and approved; nullable and should be minimized/pseudonymized where appropriate |
| `session_id` | string | Groups events within one login session |

## Supported event types and type-specific fields

### LOGIN
| Field | Type |
|---|---|
| `success` | bool |
| `auth_method` | enum: `password`, `token`, `mfa` |

### LOGOUT
_(no extra fields — common fields only)_

### VIEW_STOCK
| Field | Type |
|---|---|
| `symbol` | string |

### ORDER
| Field | Type |
|---|---|
| `symbol` | string |
| `order_type` | enum: `buy`, `sell` |
| `quantity` | positive int |
| `price` | positive finite number |
| `order_value` | positive finite number (`quantity * price`, stored directly for fast feature computation) |

### CANCEL_ORDER
| Field | Type |
|---|---|
| `original_order_id` | string (references the source order; preserve the broker's identifier) |
| `time_since_order_ms` | non-negative number |

### API_REQUEST
| Field | Type |
|---|---|
| `endpoint` | string |
| `method` | enum: `GET`, `POST`, `PUT`, `DELETE` |
| `status_code` | int from 100 through 599 |
| `client_id` | string (for API-client-level baselining, separate from account_id) |

### TOKEN_REFRESH
| Field | Type |
|---|---|
| `token_type` | enum: `access`, `refresh` |

### PASSWORD_CHANGE
| Field | Type |
|---|---|
| `initiated_by` | enum: `user`, `admin_reset` |

### DEVICE_CHANGE
| Field | Type |
|---|---|
| `previous_device_id` | string |
| `new_device_id` | string |

`src/threat_detection/ingestion/schema.py` implements this canonical contract
as `NormalizedEvent`; the API accepts the same model. The abstract
`BrokerEventAdapter` in `ingestion/base.py` is the extension point for mapping a
broker-specific record into it. `ConfiguredFieldMapAdapter` supports flat
source-field names and event-type aliases. The optional `POST /score/source`
endpoint uses this adapter when `THREAT_DETECTION_FIELD_MAP` is configured at
startup; `THREAT_DETECTION_EVENT_TYPE_MAP` can translate source event names.
Mappings use JSON objects from canonical field name to source field name, and
from source event-type alias to canonical event type. The endpoint handles flat
records only; nested or value-transforming payloads need a custom
`BrokerEventAdapter`. No provider-specific mapping, broker connection, or
polling is included. The endpoint requires a configured bearer key and is
intended for local integration development; its static key check is not
production identity management.
The model validates the event type and rejects undeclared fields. Type-specific
attributes are optional because adapters may have partial telemetry; each
detector must treat missing signals as unavailable, not as proof of normal or
malicious behavior. Timestamp offsets are required. If an order has neither a
quantity nor an order value, it does not update that account's order baseline.

## Ground-truth labeling (synthetic data only)

The original generator supplies the following extra fields to its evaluator.
The multi-session simulator keeps case truth on a separate record and
passes only normalized observations into scoring.

| Field | Type | Notes |
|---|---|---|
| `is_attack` | bool | Ground truth — never exposed to the detection pipeline, only to the evaluation harness |
| `attack_type` | enum or null: `account_takeover`, `api_abuse`, `automated_trading`, `none` | Used to compute per-attack-type recall |

## Design notes

- `account_id` and `client_id` are tracked separately — account-level behavior (a human trader) and API-client-level behavior (a program hitting the API) get their own baselines, since their "normal" looks completely different.
- `order_value` is denormalized (computed at write time) rather than computed on read, because the feature-extraction layer needs it constantly and recomputing `quantity * price` per query is wasted work at real-time scale.
- Every event is immutable once written — corrections happen via new events (e.g. a cancel is its own event referencing the original order), never by editing history. This keeps the audit trail honest, which matters for a security project specifically.
