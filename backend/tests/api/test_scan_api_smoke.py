import uuid
from datetime import UTC, datetime

import httpx
import pytest

from api.config import clear_settings_cache
from api.deps import OrgContext, Principal, get_db, get_org_context
from api.main import create_app
from database.models import Organization, OrganizationMember, Role, User
from database.session import create_local_schema, dispose_engine, get_engine, get_sessionmaker
from security.passwords import hash_password
from security.rbac import role_definitions


@pytest.mark.asyncio
async def test_scan_url_end_to_end_inline(test_env, monkeypatch):
    # Ensure settings point at the test DB created by the fixture.
    clear_settings_cache()
    app = create_app()
    engine = get_engine()
    await create_local_schema(engine)
    factory = get_sessionmaker()

    async with factory() as db:
        role_def = next(d for d in role_definitions() if d["key"] == "owner")
        role = Role(key="owner", name=role_def["name"], permissions=list(role_def["permissions"]), is_system=True)
        db.add(role)
        await db.flush()
        org = Organization(name="API Smoke Org", slug=f"api-smoke-{uuid.uuid4().hex[:8]}")
        user = User(email=f"api-{uuid.uuid4().hex[:6]}@example.test", password_hash=hash_password("TestPass123!"), full_name="API User", status="active")
        db.add_all([org, user])
        await db.flush()
        db.add(OrganizationMember(org_id=org.id, user_id=user.id, role_id=role.id, status="active"))
        await db.commit()
        org_id, user_id = org.id, user.id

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
            principal = Principal(
                user_id=user_id,
                api_key_id=None,
                org_id=org_id,
                auth_method="user",
                auth_time=datetime.now(UTC),
                amr=["pwd"],
                permissions=frozenset(next(d for d in role_definitions() if d["key"] == "owner")["permissions"]),
            )
            return OrgContext(
                org_id=org_id,
                user_id=user_id,
                role="owner",
                permissions=principal.permissions,
                principal=principal,
                organization=org,
            )

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[get_org_context] = override_org_context

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        resp = await client.post("/api/v1/scan/url", json={"url": "http://secure-login-example.xyz/login", "context": "pytest"})
        assert resp.status_code == 202
        body = resp.json()
        assert body["artifact_type"] == "url"
        assert body["status"] in {"queued", "completed"}  # inline mode may complete before response
        inv_id = body["id"]

        detail = await client.get(f"/api/v1/investigations/{inv_id}")
        assert detail.status_code == 200
        detail_body = detail.json()
        assert detail_body["status"] == "completed"
        assert detail_body["report_available"] is True
        assert detail_body["risk"]["risk_level"] is not None

        status_resp = await client.get(f"/api/v1/investigations/{inv_id}/status")
        assert status_resp.status_code == 200
        assert status_resp.json()["status"] == "completed"

    await dispose_engine()
