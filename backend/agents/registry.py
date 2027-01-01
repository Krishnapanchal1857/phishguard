"""Stable agent catalogue (docs/03 §2) and definition seeding."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database.models import AgentDefinition

AGENT_VERSION = "1.0.0"

AGENT_SPECS: dict[str, dict[str, Any]] = {
    "orchestrator": {
        "role_summary": "Turns observations and coverage gaps into bounded plans; enforces budgets and deadlines; never scores evidence.",
        "tools": ["investigation.read_state_summary", "plan.validate"],
        "max_tool_calls": 6,
    },
    "url_investigation": {
        "role_summary": "Analyzes URL structure and sandbox fetch results; extracts indicators; no reputation, ML or risk scoring.",
        "tools": ["url.parse", "sandbox.fetch_url"],
        "max_tool_calls": 6,
    },
    "email_investigation": {
        "role_summary": "Parses EML/MIME, evaluates header-reported authentication, extracts links and attachments; static file analysis.",
        "tools": ["email.parse_mime", "email.verify_auth", "email.extract_entities", "file.static_analyze", "sandbox.fetch_url"],
        "max_tool_calls": 8,
    },
    "smishing": {
        "role_summary": "Analyzes SMS/messaging content and UPI patterns in English, Hindi, Marathi and code-mixed text.",
        "tools": ["message.analyze_content"],
        "max_tool_calls": 4,
    },
    "qr_investigation": {
        "role_summary": "Decodes QR images in the sandbox, classifies payloads and emits indicators.",
        "tools": ["qr.decode", "url.parse", "sandbox.fetch_url"],
        "max_tool_calls": 5,
    },
    "threat_intelligence": {
        "role_summary": "Queries configured providers with caching and provenance; reports unconfigured providers as coverage gaps.",
        "tools": ["ti.lookup", "dns.resolve", "rdap.lookup"],
        "max_tool_calls": 8,
    },
    "ml_detection": {
        "role_summary": "Runs only active approved models; attaches calibrated probability and explanations; abstains on OOD input.",
        "tools": ["ml.score_url", "ml.score_email", "ml.score_message", "ml.score_file"],
        "max_tool_calls": 3,
    },
    "brand_correlation": {
        "role_summary": "Matches brand catalogue signals and clusters related org indicators into suggested campaigns.",
        "tools": ["brand.match", "correlation.link", "campaign.cluster"],
        "max_tool_calls": 6,
    },
    "decision_response": {
        "role_summary": "Reads deterministic risk, records the decision, proposes catalogue actions and requests approvals.",
        "tools": ["risk.read_assessment", "report.generate", "response.propose_action", "response.read_status"],
        "max_tool_calls": 8,
    },
}

AGENT_ORDER: tuple[str, ...] = tuple(AGENT_SPECS)


async def ensure_agent_definition(session: AsyncSession, agent_key: str) -> AgentDefinition:
    spec = AGENT_SPECS.get(agent_key)
    if spec is None:
        raise KeyError(f"unknown agent: {agent_key}")
    row = (
        await session.execute(
            select(AgentDefinition).where(
                AgentDefinition.agent_key == agent_key,
                AgentDefinition.enabled.is_(True),
            )
        )
    ).scalars().first()
    if row is not None:
        return row
    row = AgentDefinition(
        agent_key=agent_key,
        version=AGENT_VERSION,
        role_summary=spec["role_summary"],
        tool_allowlist=list(spec["tools"]),
        max_tool_calls=int(spec["max_tool_calls"]),
        enabled=True,
    )
    session.add(row)
    await session.flush()
    return row


async def ensure_all_agent_definitions(session: AsyncSession) -> list[AgentDefinition]:
    return [await ensure_agent_definition(session, key) for key in AGENT_ORDER]


__all__ = ["AGENT_ORDER", "AGENT_SPECS", "AGENT_VERSION", "ensure_agent_definition", "ensure_all_agent_definitions"]
