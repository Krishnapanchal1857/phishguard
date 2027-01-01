"""SMS / messaging artifact analyzer (deterministic, multilingual keyword pack)."""

from __future__ import annotations

import re
import unicodedata
from typing import Any

import detection.constants as C
from detection.analyzers._common import (
    channel_script_profile,
    extract_emails,
    extract_phones,
    extract_upi,
    extract_urls,
    make_indicator,
    url_risk_signals,
)
from detection.normalization import (
    clean_finding,
    dedupe_indicators,
    gap_finding,
    match_keyword_groups,
    positive_finding,
)
from detection.upi import assess_upi_payment, parse_upi_uri
from schemas.detection import DetectionResult, ExtractedIndicator, Finding

MAX_MESSAGE_LENGTH = 5000
_SENDER_RE = re.compile(r"^[A-Za-z0-9 _.\-+]{1,80}$")
_CHANNELS = {"sms", "whatsapp", "rcs", "other"}


def _normalize_text(text: str) -> str:
    cleaned = unicodedata.normalize("NFC", text or "")
    cleaned = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", " ", cleaned)
    return re.sub(r"[ \t]+", " ", cleaned).strip()


def _group_matches(groups: list[dict[str, Any]], text_hash: str) -> list[Finding]:
    findings: list[Finding] = []
    for match in groups:
        findings.append(
            positive_finding(
                category=str(match["category"]),
                severity=float(match["severity"]),
                reliability=float(match["reliability"]),
                source_name="rule:keyword_pack",
                title=str(match["title"]),
                summary="Message matched the " + str(match["group"]).replace("_", " ") + " keyword pack.",
                evidence_type="rule_match",
                freshness=C.DEFAULT_FRESHNESS,
                payload={
                    "finding_id": f"kw:{match['group']}:{text_hash[:12]}",
                    "group": match["group"],
                    "matched_terms": list(match["matched_terms"])[:12],
                    "keyword_pack_version": C.KEYWORD_PACK_VERSION,
                },
            )
        )
    return findings


def analyze_message(
    text: str,
    channel: str = "sms",
    sender_hint: str | None = None,
) -> DetectionResult:
    """Analyze a text message. Never performs network I/O."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Message text must be a non-empty string")
    if len(text) > MAX_MESSAGE_LENGTH:
        raise ValueError(f"Message text exceeds {MAX_MESSAGE_LENGTH} characters")
    channel_value = (channel or "sms").strip().lower()
    if channel_value not in _CHANNELS:
        raise ValueError("channel must be one of sms, whatsapp, rcs, other")

    normalized_text = _normalize_text(text)
    lowered = normalized_text.lower()
    script, lang_confidence, low_language_confidence = channel_script_profile(normalized_text)
    findings: list[Finding] = []
    warnings: list[str] = []
    indicators: list[ExtractedIndicator] = []

    # --- Keyword packs -----------------------------------------------------
    groups = match_keyword_groups(normalized_text)
    findings.extend(_group_matches(groups, normalized_text))
    matched_group_names = {g["group"] for g in groups}
    composite_hits = sorted(matched_group_names & set(C.COMPOSITE_THEMES))
    if len(composite_hits) >= 2:
        findings.append(
            positive_finding(
                category="content_social_engineering",
                severity=0.66,
                reliability=0.82,
                source_name="rule:composite_theme",
                title="Multiple social-engineering themes combine in one message",
                summary="The message combines several high-risk themes: " + ", ".join(composite_hits) + ".",
                payload={"check": "composite_themes", "themes": composite_hits, "keyword_pack_version": C.KEYWORD_PACK_VERSION},
            )
        )

    # --- Embedded links ----------------------------------------------------
    urls = extract_urls(normalized_text)
    if urls:
        link_result = url_risk_signals(urls)
        link_findings: list[Finding] = []
        brand_findings: list[Finding] = []
        for finding in link_result["by_category"].get("brand_similarity", []):
            brand_findings.append(finding.model_copy(update={"category": "brand_similarity"}))
        for category, items in link_result["by_category"].items():
            target = "content_social_engineering" if category == "brand_similarity" else "link_analysis"
            for finding in items:
                if category == "brand_similarity":
                    finding = finding.model_copy(update={"category": "content_social_engineering"})
                link_findings.append(finding)
        if link_findings:
            findings.extend(link_findings)
        elif link_result["analyzed"]:
            findings.append(
                clean_finding(
                    category="link_analysis",
                    reliability=0.7,
                    source_name="rule:url_static",
                    title="Embedded links showed no static phishing indicators",
                    summary=f"{len(link_result['analyzed'])} URL(s) were analyzed statically; live content and reputation were not checked.",
                    payload={"check": "links_clean", "urls_analyzed": len(link_result["analyzed"]), "static_checks_only": True},
                )
            )
        indicators.extend(link_result["indicators"])

    # --- UPI payment requests ---------------------------------------------
    for raw in extract_upi(normalized_text):
        payment = parse_upi_uri(raw)
        if payment is None:
            continue
        assessment = assess_upi_payment(payment)
        indicators.append(make_indicator("upi_id", payment.payee_address, payment.payee_address))
        for check in assessment.get("suspicious_checks", []):
            findings.append(
                positive_finding(
                    category="payment_patterns",
                    severity=float(check.get("severity", 0.45)),
                    reliability=float(check.get("reliability", 0.75)),
                    source_name="rule:upi_static",
                    title=str(check.get("title", "Suspicious UPI payment details"))[:250],
                    summary=str(check.get("detail", ""))[:1500],
                    payload={
                        "check": check.get("check"),
                        "payee_address": payment.payee_address,
                        "amount": payment.amount or None,
                        "malformed": payment.malformed,
                        "note": assessment.get("note"),
                    },
                )
            )
        break  # one UPI URI is enough for deterministic checks; more add no signal

    # --- Extracted identifiers --------------------------------------------
    for address in extract_emails(normalized_text):
        indicators.append(make_indicator("email_address", address, address))
    phones = extract_phones(normalized_text)
    for phone in phones:
        if sender_hint and phone in re.sub(r"\D", "", sender_hint):
            continue
        indicators.append(make_indicator("phone_number", phone, phone))
    if sender_hint and _SENDER_RE.match(sender_hint.strip()):
        digits = re.sub(r"\D", "", sender_hint)
        if len(digits) >= 10:
            indicators.append(make_indicator("phone_number", digits, sender_hint.strip()))

    # --- Language and coverage --------------------------------------------
    if low_language_confidence:
        warnings.append(
            f"Message script '{script}' is outside the supported English/Hindi/Marathi keyword packs; content checks may be incomplete."
        )
        findings.append(
            gap_finding(
                category="content_social_engineering",
                reliability=0.6,
                source_name="rule:language_support",
                title="Language may be outside the deterministic keyword packs",
                summary="Only English, Hindi, Marathi and code-mixed patterns are covered; treat content-signal coverage as low confidence.",
                payload={"check": "language_support", "script": script, "confidence": lang_confidence},
            )
        )

    if not urls:
        # No links present: link category is simply absent from scoring; note it.
        findings.append(
            gap_finding(
                category="link_analysis",
                reliability=0.7,
                source_name="rule:url_static",
                title="No links were present in the message",
                summary="There was no URL in the message to analyze.",
                payload={"check": "no_links_present", "url_count": 0},
            )
        )

    normalized: dict[str, Any] = {
        "channel": channel_value,
        "text": normalized_text[:MAX_MESSAGE_LENGTH],
        "length": len(text),
        "sender_hint": sender_hint[:80] if sender_hint else None,
        "url_count": len(urls),
        "urls": urls[:25],
        "upi_uri_count": len(extract_upi(normalized_text)),
        "language": {"script": script, "confidence": lang_confidence, "supported_pack": not low_language_confidence},
        "keyword_groups": [(g["group"], list(g["matched_terms"])[:8]) for g in groups],
        "static_analysis_only": True,
        "network_fetch_performed": False,
    }

    return DetectionResult(
        artifact_type="message",
        normalized_artifact=normalized,
        findings=findings,
        extracted_indicators=dedupe_indicators(indicators),
        warnings=warnings[:10],
        module_versions=dict(C.MODULE_VERSIONS),
    )


__all__ = ["MAX_MESSAGE_LENGTH", "analyze_message"]
