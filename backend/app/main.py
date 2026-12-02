"""FastAPI application factory."""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from slowapi.errors import RateLimitExceeded

from app import __version__
from app.api import auth, findings, reports, scans, triage
from app.auth.deps import require_role
from app.api.limiter import limiter
from app.api.schemas import Health
from app.config import Settings, get_settings
from app.core.pipeline import shutdown_executor
from app.db import crud
from app.db.session import init_engine, session_scope

log = logging.getLogger("secscan")

DOC_PATHS = ("/docs", "/redoc", "/openapi.json")
CSP = ("default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
       "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")

DESCRIPTION = """
Static security analysis for **public GitHub repositories**.

Submit a repository URL, the server shallow-clones it into a temporary directory, runs
Bandit, Semgrep, a secrets detector and an OSV dependency check (static analysis only -
the scanned code is never executed), normalises everything into one schema and stores it.

Typical flow: `POST /api/scans` -> poll `GET /api/scans/{id}` -> `GET /api/scans/{id}/findings`
-> `GET /api/scans/{id}/report.pdf`.
"""


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
        init_engine(settings.database_url)
        with session_scope() as db:
            interrupted = crud.fail_interrupted_scans(db)
        if interrupted:
            log.warning("Marked %d interrupted scan(s) as failed", interrupted)
        try:
            yield
        finally:
            shutdown_executor()

    app = FastAPI(title="SecScan API", version=__version__, description=DESCRIPTION,
                  docs_url="/docs", redoc_url="/redoc", lifespan=lifespan)
    app.state.settings = settings
    app.state.limiter = limiter

    @app.exception_handler(RateLimitExceeded)
    async def _rate_limited(request: Request, exc: RateLimitExceeded) -> JSONResponse:
        return JSONResponse(
            status_code=429, headers={"Retry-After": "60"},
            content={"detail": "Too many requests. Please wait a minute before trying again."},
        )

    app.add_middleware(
        CORSMiddleware, allow_origins=settings.cors_origins, allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type", "Authorization", "X-Requested-With"], allow_credentials=True, max_age=600,
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        path = request.url.path
        is_doc = path in DOC_PATHS or path.startswith(("/docs/", "/redoc/"))
        if not is_doc:  # Swagger UI needs inline scripts / CDN assets
            response.headers.setdefault("Content-Security-Policy", CSP)
        if path.startswith("/api/") and path != "/api/health":
            response.headers.setdefault("Cache-Control", "no-store")
        if request.url.scheme == "https":
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    # Everything under /api needs at least a viewer when auth is on; login/me/health stay reachable.
    viewer = [Depends(require_role("viewer"))]
    app.include_router(auth.router)
    app.include_router(scans.router, dependencies=viewer)
    app.include_router(findings.router, dependencies=viewer)
    app.include_router(reports.router, dependencies=viewer)
    app.include_router(triage.router, dependencies=viewer)  # POST/DELETE add the stricter analyst check

    @app.get("/api/health", response_model=Health, tags=["meta"])
    def health() -> Health:
        return Health(version=__version__)

    _mount_frontend(app, settings)
    return app


def _mount_frontend(app: FastAPI, settings: Settings) -> None:
    """Serve the built React app (single-page app) when ``frontend_dist`` is configured."""
    if not settings.frontend_dist:
        return
    dist = Path(settings.frontend_dist).resolve()
    index = dist / "index.html"
    if not index.is_file():
        log.warning("frontend_dist %s has no index.html; not serving the UI", dist)
        return
    if (dist / "assets").is_dir():
        app.mount("/assets", StaticFiles(directory=dist / "assets"), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def spa(full_path: str):
        if "\x00" in full_path:
            return JSONResponse({"detail": "Not found."}, status_code=404)
        if full_path == "api" or full_path.startswith(("api/", "docs", "redoc", "openapi.json")):
            return JSONResponse({"detail": "Not found."}, status_code=404)
        try:
            candidate = (dist / full_path).resolve()
        except (ValueError, OSError):
            return JSONResponse({"detail": "Not found."}, status_code=404)
        if full_path and candidate.is_file() and candidate.is_relative_to(dist):  # no path traversal
            return FileResponse(candidate)
        return FileResponse(index)


app = create_app()
