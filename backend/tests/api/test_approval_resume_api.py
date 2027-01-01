import uuid
from datetime import UTC, datetime

import httpx
import pytest

from api.config import clear_settings_cache
from api.deps import OrgContext, Principal, get_db, get_org_context
from api.main import create_app
from database.models import Investigation, Organization, OrganizationMember, ResponseAction, Role, User
from database.session import create_local_schema, dispose_engine, get_engine, get_sessionmaker
from security.passwords import hash_password
from security.rbac import role_definitions
from services.investigations import build_url_artifact, create_investigation
from services.actions import request_action
from workflows.runner import run_investigation


@pytest.mark.asyncio
async def test_approve_action_resumes_investigation(test_env):
    clear_settings_cache()
    app = create_app()
    engine = get_engine()
    await create_local_schema(engine)
    factory = get_sessionmaker()

    role_def = next(d for d in role_definitions() if d["key"] == "owner")
    async with factory() as db:
        role = Role(key="owner", name=role_def["name"], permissions=list(role_def["permissions"]), is_system=True)
        db.add(role); await db.flush()
        org = Organization(name="API Smoke Org", slug=f"api-smoke-{uuid.uuid4().hex[:8]}")
        u1 = User(email=f"u1-{uuid.uuid4().hex[:6]}@example.test", password_hash=hash_password("TestPass123!"), full_name="U1", status="active")
        u2 = User(email=f"u2-{uuid.uuid4().hex[:6]}@example.test", password_hash=hash_password("TestPass123!"), full_name="U2", status="active")
        db.add_all([org, u1, u2]); await db.flush()
        db.add_all([
            OrganizationMember(org_id=org.id, user_id=u1.id, role_id=role.id, status="active"),
            OrganizationMember(org_id=org.id, user_id=u2.id, role_id=role.id, status="active"),
        ])
        await db.commit()
        org_id, u1_id, u2_id = org.id, u1.id, u2.id

    async with factory() as db:
        inv, _ = await create_investigation(db, org_id=org_id, user_id=u1_id, artifact=build_url_artifact("http://secure-login-example.xyz/login", "pytest"), settings=test_env)
        inv_id = inv.id
        await db.commit()
    await run_investigation(inv_id, org_id, settings=test_env)

    async with factory() as db:
        action, _ = await request_action(db, org_id=org_id, investigation_id=inv_id, action_type="domain_block", requested_by_agent_run_id=None, requested_by_user_id=u1_id, target_ref="secure-login-example.xyz", reason="test", actor_user_id=u1_id)
        inv = await db.get(Investigation, inv_id)
        inv.status = "awaiting_approval"
        await db.commit()
        action_id, action_version = action.id, action.version

    async def override_get_db():
        async with factory() as db:
            try:
                yield db
                await db.commit()
            except Exception:
                await db.rollback()
                raise

    async def override_org_context():
        async with factory() as db:
            org = await db.get(Organization, org_id)
            principal = Principal(user_id=u2_id, api_key_id=None, org_id=org_id, auth_method="user", auth_time=datetime.now(UTC), amr=["pwd", "mfa"], permissions=frozenset(role_def["permissions"]))
            return OrgContext(org_id=org_id, user_id=u2_id, role="owner", permissions=principal.permissions, principal=principal, organization=org)

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_org_context] = override_org_context

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post(f"/api/v1/response/actions/{action_id}/approve", json={"reason": "ok", "expected_version": action_version})
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] in {"approved", "executing", "failed", "verified"}
        assert body["version"] >= action_version

    async with factory() as db:
        inv = await db.get(Investigation, inv_id)
        action = await db.get(ResponseAction, action_id)
        assert inv is not None and inv.status == "completed"
        assert action is not None
        assert action.status in {"approved", "failed", "executing", "verified"}

    await dispose_engine()
