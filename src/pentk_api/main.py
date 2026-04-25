"""FastAPI app factory."""
from __future__ import annotations

from fastapi import FastAPI

from pentk_api.routers import egress, engagements, health, hosts, scans


def create_app() -> FastAPI:
    app = FastAPI(title="pentk", version="0.1.0")
    app.include_router(health.router, prefix="/api")
    app.include_router(egress.router, prefix="/api")
    app.include_router(engagements.router, prefix="/api")
    app.include_router(hosts.router, prefix="/api")
    app.include_router(scans.router, prefix="/api")
    app.include_router(scans.ws_router)  # /ws/* — unprefixed
    return app


app = create_app()
