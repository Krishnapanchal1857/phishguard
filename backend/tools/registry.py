"""Static tool catalogue and ownership matrix (docs/03 §3)."""

from __future__ import annotations

from typing import Any

TOOL_CATALOGUE: dict[str, dict[str, Any]] = {
    "investigation.read_state_summary": {"owner": "orchestrator", "category": "state", "description": "Read sanitized state summary and gap list."},
    "plan.validate": {"owner": "orchestrator", "category": "state", "description": "Validate candidate plan against catalogue, DAG and budgets."},
    "url.parse": {"owner": "url_investigation", "category": "analysis", "description": "Canonicalize URL and run deterministic structural analysis."},
    "sandbox.fetch_url": {"owner": "url_investigation", "category": "sandbox", "description": "Fetch URL in the isolated sandbox with redirect/TLS capture."},
    "email.parse_mime": {"owner": "email_investigation", "category": "analysis", "description": "Bounded MIME/EML parsing and deterministic content analysis."},
    "email.verify_auth": {"owner": "email_investigation", "category": "analysis", "description": "Evaluate header-reported SPF/DKIM/DMARC results."},
    "email.extract_entities": {"owner": "email_investigation", "category": "analysis", "description": "Extract links, attachments and identifiers from parsed email."},
    "file.static_analyze": {"owner": "email_investigation", "category": "analysis", "description": "Static file inspection without execution."},
    "message.analyze_content": {"owner": "smishing", "category": "analysis", "description": "Deterministic multilingual content and UPI analysis."},
    "qr.decode": {"owner": "qr_investigation", "category": "sandbox", "description": "Decode QR image payloads in the sandbox."},
    "dns.resolve": {"owner": "threat_intelligence", "category": "intelligence", "description": "DNS resolution through configured provider."},
    "rdap.lookup": {"owner": "threat_intelligence", "category": "intelligence", "description": "RDAP registration data through configured provider."},
    "ti.lookup": {"owner": "threat_intelligence", "category": "intelligence", "description": "Reputation provider lookups for normalized indicators."},
    "ml.score_url": {"owner": "ml_detection", "category": "ml", "description": "URL ML inference (only when an approved model is active)."},
    "ml.score_email": {"owner": "ml_detection", "category": "ml", "description": "Email ML inference."},
    "ml.score_message": {"owner": "ml_detection", "category": "ml", "description": "Message ML inference."},
    "ml.score_file": {"owner": "ml_detection", "category": "ml", "description": "File ML inference."},
    "brand.match": {"owner": "brand_correlation", "category": "correlation", "description": "Brand catalogue matching for domains and content."},
    "correlation.link": {"owner": "brand_correlation", "category": "correlation", "description": "Create evidence-backed indicator correlation links."},
    "campaign.cluster": {"owner": "brand_correlation", "category": "correlation", "description": "Deterministic org-scoped campaign suggestions."},
    "risk.read_assessment": {"owner": "decision_response", "category": "state", "description": "Read the latest deterministic risk assessment."},
    "report.generate": {"owner": "decision_response", "category": "report", "description": "Build the structured report from persisted records."},
    "response.propose_action": {"owner": "decision_response", "category": "response", "description": "Validate and create a response action intent."},
    "response.read_status": {"owner": "decision_response", "category": "state", "description": "Read action status and verification evidence."},
}


def tool_owner(tool_key: str) -> str | None:
    spec = TOOL_CATALOGUE.get(tool_key)
    return spec["owner"] if spec else None


def is_tool_allowed(agent_key: str, tool_key: str, allowlist: list[str] | None = None) -> bool:
    if tool_owner(tool_key) == agent_key:
        return True
    return bool(allowlist and tool_key in allowlist and tool_owner(tool_key) == agent_key)


__all__ = ["TOOL_CATALOGUE", "is_tool_allowed", "tool_owner"]
