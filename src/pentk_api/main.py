"""FastAPI app factory."""
from __future__ import annotations

import logging
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from pentk_api.routers import (
    egress,
    engagements,
    health,
    hosts,
    knowledge,
    lhost,
    login,
    loot,
    scans,
    screenshots,
    wifi,
)

WEB_DIR = Path(__file__).resolve().parent.parent / "pentk_web" / "static"


class _HealthAccessFilter(logging.Filter):
    """Drop uvicorn access-log lines for the health endpoint.

    Dashboards (homepage, uptime monitors, the docker healthcheck) poll
    GET /api/health constantly, which otherwise floods the logs and buries
    real scan traffic. This silences only successful health pings; any other
    request — including a failing health check — still logs normally.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        return not ("/api/health" in msg and " 200 " in msg)


def _install_log_filters() -> None:
    logging.getLogger("uvicorn.access").addFilter(_HealthAccessFilter())


def create_app() -> FastAPI:
    _install_log_filters()
    app = FastAPI(title="pentk", version="0.1.0")
    app.include_router(health.router, prefix="/api")
    app.include_router(egress.router, prefix="/api")
    app.include_router(engagements.router, prefix="/api")
    app.include_router(hosts.router, prefix="/api")
    app.include_router(scans.router, prefix="/api")
    app.include_router(lhost.router, prefix="/api")
    app.include_router(login.router, prefix="/api")
    app.include_router(loot.router, prefix="/api")
    app.include_router(screenshots.router, prefix="/api")
    app.include_router(knowledge.router, prefix="/api")
    app.include_router(wifi.router, prefix="/api")
    app.include_router(scans.ws_router)  # /ws/* — unprefixed

    if WEB_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

        @app.get("/", include_in_schema=False)
        def root() -> FileResponse:
            return FileResponse(str(WEB_DIR / "index.html"))

    return app


app = create_app()
