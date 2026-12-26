"""Phase 5 account investigation API. Existing dashboard routes remain compatible."""

from contextlib import contextmanager
import hmac
import os
from threading import Lock, RLock
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, ValidationError

from threat_detection.api.risk_store import Capacity, Conflict, RiskStore
from threat_detection.detection.risk import Confirmation, MODEL, POLICY, shared_model
from threat_detection.ingestion.schema import NormalizedEvent
from threat_detection.ingestion.simulation.benchmark import BrokerageEventSource, PRESETS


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
        self.ready = False

    def model(self):
        model = self.model_provider()
        self.ready = True
        return model

    @contextmanager
    def read(self, demo):
        if demo:
            with self.demo_lock:
                yield self.demo
        else:
            yield self.store

    def replay(self, preset):
        if not self.replay_lock.acquire(blocking=False):
            raise Conflict("A demo is already running")
        try:
            model = self.model()
            fresh = RiskStore(":memory:")
            try:
                batch = []
                for event in BrokerageEventSource(PRESETS[preset]).observations():
                    batch.append(event)
                    if len(batch) == 2048:
                        fresh.submit(batch, model)
                        batch = []
                if batch:
                    fresh.submit(batch, model)
                summary = fresh.summary()
            except Exception:
                fresh.close()
                raise
            with self.demo_lock:
                self.demo.close()
                self.demo = fresh
                self.preset = preset
            return {"preset": preset, "policy": POLICY, "model": MODEL, **summary}
        finally:
            self.replay_lock.release()


_workspace = None
_init = Lock()


def workspace():
    global _workspace
    with _init:
        if _workspace is None:
            try:
                confirmations = TypeAdapter(tuple[Confirmation, ...]).validate_json(
                    os.environ.get("THREAT_DETECTION_CONFIRMATIONS", "[]"))
            except ValidationError as exc:
                raise HTTPException(503, "Invalid server confirmation configuration") from exc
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


def risk_router(normalize_source):
    router = APIRouter(prefix="/v2", tags=["Account risk"], dependencies=[Depends(_access)])

    @router.get("/summary")
    def summary(demo: bool = False):
        w = workspace()
        with w.read(demo) as store:
            return {"workspace": "demo" if demo else "submitted", "preset": w.preset if demo else None,
                    "policy": POLICY, "model": MODEL, "model_ready": w.ready, **store.summary()}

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

    @router.post("/demo/replay")
    def replay(preset: Literal["development", "demo", "stress"] = "development"):
        with _errors():
            return workspace().replay(preset)

    @router.get("/accounts")
    def accounts(demo: bool = False, limit: int = Query(100, ge=1, le=500),
                 offset: int = Query(0, ge=0)):
        with workspace().read(demo) as store:
            return {"accounts": store.accounts(limit, offset)}

    @router.get("/accounts/{account_id}/events")
    def timeline(account_id: str, demo: bool = False, limit: int = Query(100, ge=1, le=500),
                 offset: int = Query(0, ge=0)):
        with workspace().read(demo) as store:
            return {"events": store.timeline(account_id, limit, offset)}

    @router.get("/cases")
    def cases(status: Literal["open", "investigating", "legitimate", "escalated", "resolved"] | None = None,
              demo: bool = False, limit: int = Query(100, ge=1, le=500), offset: int = Query(0, ge=0)):
        with workspace().read(demo) as store:
            return {"cases": store.cases(status, limit, offset)}

    @router.get("/cases/{case_id}")
    def case(case_id: int, demo: bool = False):
        with _errors(), workspace().read(demo) as store:
            return store.case(case_id)

    @router.patch("/cases/{case_id}")
    def update(case_id: int, action: CaseUpdate, demo: bool = False):
        with _errors(), workspace().read(demo) as store:
            return store.update(case_id, action.status, action.note, action.revision)

    return router
