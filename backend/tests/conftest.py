"""Shared backend test fixtures.

Sets safe local/test defaults before importing application modules.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import pytest
import pytest_asyncio
from sqlalchemy import select

# Safe defaults for tests (individual tests may override via monkeypatch/env).
os.environ.setdefault("APP_ENV", "test")
os.environ.setdefault("RATE_LIMIT_ENABLED", "false")
os.environ.setdefault("INVESTIGATION_EXECUTION_MODE", "inline")

from api.config import clear_settings_cache, get_settings
from database.models import Organization, OrganizationMember, Role, User
from database.session import create_local_schema, dispose_engine, get_engine, get_sessionmaker
from security.passwords import hash_password
from security.rbac import role_definitions


@pytest.fixture(scope="session")
def anyio_backend():
    return "asyncio"


@pytest.fixture()
def test_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_path = tmp_path / "test.db"
    artifact_dir = tmp_path / "artifacts"
    monkeypatch.setenv("APP_ENV", "test")
    monkeypatch.setenv("DATABASE_URL", "sqlite+aiosqlite:///" + db_path.as_posix())
    monkeypatch.setenv("ARTIFACT_LOCAL_DIR", str(artifact_dir))
    monkeypatch.setenv("INVESTIGATION_EXECUTION_MODE", "inline")
    monkeypatch.setenv("RATE_LIMIT_ENABLED", "false")
    clear_settings_cache()
    yield get_settings()
    clear_settings_cache()


@pytest_asyncio.fixture()
async def db_session(test_env):
    engine = get_engine()
    await create_local_schema(engine)
    factory = get_sessionmaker()
    async with factory() as session:
        yield session
        await session.rollback()
    await dispose_engine()


@pytest_asyncio.fixture()
async def seeded_org(db_session):
    """Seed one org + owner/analyst users for service-level tests."""
    defs = {d["key"]: d for d in role_definitions()}
    roles = {}
    for key in ("owner", "org_admin", "analyst", "viewer", "security_manager"):
        d = defs[key]
        role = (await db_session.execute(select(Role).where(Role.key == key))).scalars().first()
        if role is None:
            role = Role(key=key, name=d["name"], permissions=list(d["permissions"]), is_system=True)
            db_session.add(role)
            await db_session.flush()
        roles[key] = role
    org = Organization(name="Test Org", slug=f"test-org-{uuid.uuid4().hex[:8]}")
    db_session.add(org)
    await db_session.flush()
    owner = User(email=f"owner-{uuid.uuid4().hex[:6]}@example.test", password_hash=hash_password("TestPass123!"), full_name="Owner", status="active")
    analyst = User(email=f"analyst-{uuid.uuid4().hex[:6]}@example.test", password_hash=hash_password("TestPass123!"), full_name="Analyst", status="active")
    db_session.add_all([owner, analyst])
    await db_session.flush()
    db_session.add(OrganizationMember(org_id=org.id, user_id=owner.id, role_id=roles["owner"].id, status="active"))
    db_session.add(OrganizationMember(org_id=org.id, user_id=analyst.id, role_id=roles["analyst"].id, status="active"))
    await db_session.commit()
    return {"org": org, "owner": owner, "analyst": analyst, "roles": roles}
