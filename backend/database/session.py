"""Async engine/session management and tenant context helpers (owned by backend-core).

SQLite is only permitted when ``APP_ENV`` is local/test. Every other environment requires a
PostgreSQL ``DATABASE_URL`` and schema managed by Alembic (never ``create_all``).
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker, create_async_engine

from api.config import BACKEND_DIR, Settings, get_settings
from database.base import Base

logger = logging.getLogger("phishguard.database")

_engine: AsyncEngine | None = None
_engine_url: str | None = None
_sessionmaker: async_sessionmaker[AsyncSession] | None = None


def _normalize_asyncpg_query(url: str) -> str:
    """Convert psycopg-style query params to asyncpg-compatible ones."""
    # asyncpg expects `ssl` not `sslmode`; it does not accept channel_binding.
    if "sslmode=" not in url and "channel_binding=" not in url:
        return url
    try:
        from sqlalchemy.engine import make_url

        u = make_url(url)
        q = dict(u.query)
        sslmode = q.pop("sslmode", None)
        q.pop("channel_binding", None)
        if sslmode and "ssl" not in q:
            # asyncpg accepts ssl=require/verify-ca/verify-full/disable; map common values.
            mode = str(sslmode).lower()
            if mode in {"disable", "false", "0"}:
                q["ssl"] = "disable"
            elif mode in {"require", "verify-ca", "verify-full", "prefer", "allow"}:
                # "prefer/allow" don't have direct asyncpg equivalent; require is safest default.
                q["ssl"] = "require" if mode in {"require", "prefer", "allow"} else mode
            else:
                q["ssl"] = str(sslmode)
        return u.set(query=q).render_as_string(hide_password=False)
    except Exception:
        # Best-effort fallback: strip unsupported params.
        for token in ("&channel_binding=require", "channel_binding=require&", "?channel_binding=require", "&channel_binding=disable", "channel_binding=disable&"):
            url = url.replace(token, "")
        url = url.replace("sslmode=", "ssl=")
        return url


def normalize_async_url(url: str) -> str:
    """Rewrite common driver-less URLs to their async drivers."""
    url = (url or "").strip()
    if url.startswith("postgres://"):
        url = "postgresql+asyncpg://" + url[len("postgres://") :]
        return _normalize_asyncpg_query(url)
    if url.startswith("postgresql://"):
        url = "postgresql+asyncpg://" + url[len("postgresql://") :]
        return _normalize_asyncpg_query(url)
    if url.startswith("postgresql+asyncpg://"):
        return _normalize_asyncpg_query(url)
    if url.startswith("sqlite://") and not url.startswith("sqlite+"):
        return "sqlite+aiosqlite://" + url[len("sqlite://") :]
    return url


def normalize_sync_url(url: str) -> str:
    """URL for synchronous Alembic migrations (psycopg 3 / sqlite)."""
    url = (url or "").strip()
    if url.startswith("postgres://"):
        return "postgresql+psycopg://" + url[len("postgres://") :]
    if url.startswith("postgresql+asyncpg://"):
        return "postgresql+psycopg://" + url[len("postgresql+asyncpg://") :]
    if url.startswith("postgresql://"):
        return "postgresql+psycopg://" + url[len("postgresql://") :]
    if url.startswith("sqlite+aiosqlite://"):
        return "sqlite://" + url[len("sqlite+aiosqlite://") :]
    return url


def _is_sqlite_url(url: str) -> bool:
    return url.strip().lower().startswith("sqlite")


def local_sqlite_path(settings: Settings) -> Path:
    env = settings.normalized_env if settings.is_local_or_test else "local"
    data_dir = BACKEND_DIR / ".data"
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir / f"phishguard-{env}.db"


def resolve_database_url(settings: Settings | None = None) -> str:
    """Resolve the runtime database URL, enforcing the local/test-only SQLite rule."""
    settings = settings or get_settings()
    raw = (settings.database_url or "").strip()
    if not raw:
        if not settings.is_local_or_test:
            raise RuntimeError(
                "DATABASE_URL must be set to a PostgreSQL URL when APP_ENV is not local/test."
            )
        path = local_sqlite_path(settings)
        return "sqlite+aiosqlite:///" + path.as_posix()
    url = normalize_async_url(raw)
    if _is_sqlite_url(url) and not settings.is_local_or_test:
        raise RuntimeError(
            f"Refusing to use SQLite in APP_ENV={settings.normalized_env}. "
            "PostgreSQL is required outside local/test."
        )
    return url


def resolve_migration_url(settings: Settings | None = None) -> str:
    """Resolve the synchronous URL used by Alembic (migration role)."""
    settings = settings or get_settings()
    raw = (settings.database_migration_url or settings.database_url or "").strip()
    if not raw:
        if not settings.is_local_or_test:
            raise RuntimeError(
                "DATABASE_MIGRATION_URL (or DATABASE_URL) must be set for migrations outside local/test."
            )
        path = local_sqlite_path(settings)
        return "sqlite:///" + path.as_posix()
    url = normalize_sync_url(raw)
    if _is_sqlite_url(url) and not settings.is_local_or_test:
        raise RuntimeError("Refusing to run migrations against SQLite outside local/test.")
    return url


def create_engine_for_url(url: str, *, settings: Settings | None = None) -> AsyncEngine:
    """Create an async engine and attach SQLite foreign-key enforcement."""
    settings = settings or get_settings()
    async_url = normalize_async_url(url)
    if _is_sqlite_url(async_url) and not settings.is_local_or_test:
        raise RuntimeError("SQLite is not permitted outside APP_ENV=local/test.")
    kwargs: dict[str, Any] = {"pool_pre_ping": True}
    if _is_sqlite_url(async_url):
        kwargs["connect_args"] = {"check_same_thread": False}
    engine = create_async_engine(async_url, **kwargs)
    if _is_sqlite_url(async_url):

        @event.listens_for(engine.sync_engine, "connect")
        def _enable_sqlite_fk(dbapi_connection, _connection_record):  # pragma: no cover - driver hook
            cursor = dbapi_connection.cursor()
            try:
                cursor.execute("PRAGMA foreign_keys=ON")
            finally:
                cursor.close()

    return engine


def get_engine() -> AsyncEngine:
    global _engine, _engine_url, _sessionmaker
    url = resolve_database_url(get_settings())
    if _engine is None or _engine_url != url:
        _engine = create_engine_for_url(url)
        _engine_url = url
        _sessionmaker = async_sessionmaker(_engine, expire_on_commit=False, autoflush=False)
    return _engine


def get_sessionmaker() -> async_sessionmaker[AsyncSession]:
    get_engine()
    assert _sessionmaker is not None
    return _sessionmaker


async def dispose_engine() -> None:
    global _engine, _engine_url, _sessionmaker
    if _engine is not None:
        await _engine.dispose()
    _engine = None
    _engine_url = None
    _sessionmaker = None


@asynccontextmanager
async def session_scope(
    sessionmaker: async_sessionmaker[AsyncSession] | None = None,
) -> AsyncIterator[AsyncSession]:
    """Context manager for scripts/workers: commits on success, rolls back on error."""
    factory = sessionmaker or get_sessionmaker()
    async with factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


async def set_tenant_context(
    session: AsyncSession,
    org_id: Any,
    user_id: Any | None = None,
    request_id: str | None = None,
) -> None:
    """Set transaction-local tenant context for PostgreSQL RLS (no-op on SQLite).

    Uses ``set_config(..., true)`` so settings never leak across pooled connections.
    """
    try:
        bind = session.get_bind()
        dialect = getattr(getattr(bind, "dialect", None), "name", "")
    except Exception:  # pragma: no cover - defensive
        dialect = ""
    if dialect != "postgresql":
        return
    await session.execute(
        text("SELECT set_config('app.current_org_id', :value, true)"),
        {"value": str(org_id)},
    )
    await session.execute(
        text("SELECT set_config('app.current_user_id', :value, true)"),
        {"value": str(user_id) if user_id is not None else ""},
    )
    await session.execute(
        text("SELECT set_config('app.request_id', :value, true)"),
        {"value": request_id or ""},
    )


async def clear_tenant_context(session: AsyncSession) -> None:
    """Reset transaction-local tenant context (PostgreSQL only)."""
    try:
        bind = session.get_bind()
        dialect = getattr(getattr(bind, "dialect", None), "name", "")
    except Exception:  # pragma: no cover - defensive
        dialect = ""
    if dialect != "postgresql":
        return
    for key in ("app.current_org_id", "app.current_user_id", "app.request_id"):
        await session.execute(text("SELECT set_config(:key, '', true)"), {"key": key})


async def create_local_schema(engine: AsyncEngine, settings: Settings | None = None) -> None:
    """Create all tables for local/test environments only (never in production)."""
    settings = settings or get_settings()
    if not settings.is_local_or_test:
        raise RuntimeError("create_local_schema is only allowed for APP_ENV=local/test; use Alembic.")
    async with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS citext"))
        await conn.run_sync(Base.metadata.create_all)
