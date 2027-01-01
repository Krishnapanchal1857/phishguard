import uuid

import pytest
from sqlalchemy import func, select

from database.models import Evidence, Investigation, ResponseAction, Role, ScanHistory, ToolExecution
from database.session import create_local_schema, dispose_engine, get_engine, get_sessionmaker
from services.investigations import build_url_artifact, create_investigation
from workflows.runner import run_investigation


@pytest.mark.asyncio
async def test_url_investigation_runs_inline(test_env, seeded_org):
    # seeded_org committed using its own session; create a fresh session for the workflow.
    factory = get_sessionmaker()
    org = seeded_org["org"]
    owner = seeded_org["owner"]

    async with factory() as db:
        inv, reused = await create_investigation(
            db,
            org_id=org.id,
            user_id=owner.id,
            artifact=build_url_artifact("http://secure-login-example.xyz/verify?id=8821", "pytest smoke"),
            settings=test_env,
        )
        inv_id = inv.id
        await db.commit()

    assert reused is False
    await run_investigation(inv_id, org.id, settings=test_env)

    async with factory() as db:
        inv = await db.get(Investigation, inv_id)
        assert inv is not None
        assert inv.status == "completed"
        assert inv.final_risk_assessment_id is not None
        assert inv.report_object_key

        evidence_count = (await db.execute(select(func.count()).select_from(Evidence).where(Evidence.investigation_id == inv_id))).scalar_one()
        tool_count = (await db.execute(select(func.count()).select_from(ToolExecution).where(ToolExecution.investigation_id == inv_id))).scalar_one()
        action_count = (await db.execute(select(func.count()).select_from(ResponseAction).where(ResponseAction.investigation_id == inv_id))).scalar_one()
        history = (await db.execute(select(ScanHistory).where(ScanHistory.investigation_id == inv_id))).scalars().first()

        assert evidence_count > 0
        assert tool_count > 0
        assert action_count >= 1
        assert history is not None
        assert history.status == "completed"
        assert history.risk_level is not None
