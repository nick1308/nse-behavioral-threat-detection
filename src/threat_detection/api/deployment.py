"""Protected, single-worker entry point for the packaged analyst service."""
from contextlib import asynccontextmanager
import os
import sqlite3

from fastapi import FastAPI, HTTPException

from threat_detection.api import risk_routes


def create_app():
    key = os.environ.get("THREAT_DETECTION_API_KEY", "")
    if len(key) < 32 or not key.isascii() or not key.isprintable() or " " in key:
        raise RuntimeError("Set THREAT_DETECTION_API_KEY to a random URL-safe key of at least 32 characters")
    path = os.environ.get("THREAT_DETECTION_DB_PATH", "")
    if not path.strip() or path == ":memory:":
        raise RuntimeError("Set THREAT_DETECTION_DB_PATH to a persistent file")
    from threat_detection.api import main

    @asynccontextmanager
    async def lifespan(app):
        workspace = risk_routes.workspace()
        workspace.model()
        workspace.store.summary()
        yield

    app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.get("/")(main.dashboard)
    app.get("/dashboard.js")(main.dashboard_script)
    app.get("/dashboard.css")(main.dashboard_styles)
    app.get("/health")(main.health)
    app.include_router(risk_routes.risk_router(main._normalize_source))

    @app.get("/ready")
    def ready():
        workspace = risk_routes.workspace()
        try:
            workspace.store.summary()
        except sqlite3.Error:
            raise HTTPException(503, "Storage unavailable") from None
        if not workspace.ready:
            raise HTTPException(503, "Model unavailable")
        return {"status": "ready"}

    return app
