"""PhishGuard AI FastAPI application."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import Any

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from api.config import get_settings
from api.errors import register_exception_handlers
from api.middleware import RequestContextMiddleware
from api.routers import admin, auth, notifications, organizations, users
from database.session import (
    create_local_schema,
    dispose_engine,
    get_engine,
    get_sessionmaker,
    session_scope,
)

logger = logging.getLogger("phishguard.api")


async def _seed_agent_definitions() -> None:
    """Best-effort agent catalogue seed (safe to skip on partially initialized DBs)."""
    try:
        from agents.registry import ensure_all_agent_definitions

        async with session_scope() as session:
            await ensure_all_agent_definitions(session)
    except Exception:  # noqa: BLE001 - startup should not fail when schema is not ready
        logger.debug("agent definition seed skipped", exc_info=True)


def _include_optional(router_root: APIRouter, module_name: str, attr: str = "router") -> None:
    try:
        module = __import__(f"api.routers.{module_name}", fromlist=[attr])
        router = getattr(module, attr)
        router_root.include_router(router)
    except Exception as exc:  # noqa: BLE001 - optional routers are wired as they land
        logger.debug("optional router %s not loaded: %s", module_name, exc)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    settings = get_settings()
    engine = get_engine()
    if settings.is_local_or_test:
        await create_local_schema(engine, settings)
        await _seed_agent_definitions()
    yield
    await dispose_engine()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        docs_url="/docs" if settings.is_local_or_test else None,
        redoc_url="/redoc" if settings.is_local_or_test else None,
        openapi_url="/openapi.json" if settings.is_local_or_test else None,
        lifespan=lifespan,
    )

    app.add_middleware(RequestContextMiddleware, settings=settings)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins or (["http://localhost:3000"] if settings.is_local_or_test else []),
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Request-Id",
            "Idempotent-Replayed",
            "Retry-After",
            "Location",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "X-RateLimit-Reset",
        ],
    )
    register_exception_handlers(app)

    api = APIRouter(prefix="/api/v1")
    # Core (owned by backend-core).
    api.include_router(auth.router)
    api.include_router(users.router)
    api.include_router(notifications.router)
    api.include_router(organizations.router)
    api.include_router(admin.router)
    # Feature routers (owned by api-features / workflow workstreams).
    for name in (
        "investigations",
        "scans",
        "intelligence",
        "agents",
        "response",
        "history",
        "analytics",
        "events",
    ):
        _include_optional(api, name)
    app.include_router(api)

    @app.get("/health", tags=["system"], include_in_schema=False)
    async def health() -> dict[str, Any]:
        return {"status": "ok", "service": "phishguard-api", "env": settings.normalized_env}

    @app.get("/ready", tags=["system"], include_in_schema=False)
    async def ready() -> dict[str, Any]:
        db_ok = False
        try:
            async with get_sessionmaker()() as session:
                await session.execute(text("SELECT 1"))
            db_ok = True
        except Exception:
            logger.warning("readiness db check failed", exc_info=True)
        status = "ready" if db_ok else "degraded"
        return {"status": status, "database": db_ok}

    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {"service": settings.app_name, "docs": "/docs" if settings.is_local_or_test else ""}

    return app


app = create_app()
