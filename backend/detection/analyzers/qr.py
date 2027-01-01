"""Decoded QR payload analyzer (deterministic; receives the decoded string)."""

from __future__ import annotations

import hashlib
import re
from typing import Any

import detection.constants as C
from detection.analyzers._common import (
    extract_emails,
    extract_phones,
    extract_urls,
    make_indicator,
    url_risk_signals,
)
from detection.normalization import (
    clean_finding,
    dedupe_indicators,
    gap_finding,
    looks_like_url,
    positive_finding,
)
from detection.upi import assess_upi_payment, parse_upi_uri
from schemas.detection import DetectionResult, ExtractedIndicator, Finding

MAX_QR_PAYLOAD_LENGTH = 8192
_TEXT_TERMS = tuple(dict.fromkeys(C.QR_TEXT_SCAM_TERMS))
_TERM_RE = {term: re.compile(r"(?<![\w])" + re.escape(term.lower()) + r"(?![\w])") for term in _TEXT_TERMS}


def _text_scam_findings(payload: str) -> list[Finding]:
    lowered = payload.lower()
    hits = [term for term, pattern in _TERM_RE.items() if term and pattern.search(lowered)]
    if not hits:
        return []
    severity = min(0.62, 0.30 + 0.05 * len(hits))
    return [
        positive_finding(
            category="decoded_payload",
            severity=severity,
            reliability=0.74,
            source_name="rule:qr_text",
            title="QR code carries text containing scam or payment language",
            summary="The decoded payload is plain text matching: " + ", ".join(hits[:8]) + ".",
            payload={"check": "qr_text_terms", "matched_terms": hits[:12], "qrcode_only_text": True},
        )
    ]


def _map_url_finding(finding: Finding) -> Finding:
    category = finding.category
    if category == "brand_similarity":
        target = "brand_similarity"
    elif category == "redirect_behavior":
        target = "redirect_behavior"
    else:  # url_structure, domain_infrastructure, redirect, anything URL-derived
        target = "link_analysis"
    return finding.model_copy(update={"category": target, "payload": {**finding.payload, "original_category": category}})


def analyze_qr(payload: str) -> DetectionResult:
    """Analyze the decoded text of a QR code. Raises ValueError for empty or oversize input."""
    if not isinstance(payload, str) or not payload.strip():
        raise ValueError("Decoded QR payload is empty")
    if len(payload) > MAX_QR_PAYLOAD_LENGTH:
        raise ValueError(f"QR payload exceeds {MAX_QR_PAYLOAD_LENGTH} characters")

    text = payload.strip()
    findings: list[Finding] = []
    indicators: list[ExtractedIndicator] = []
    warnings: list[str] = []
    payload_kind = "text"
    detail: dict[str, Any] = {}

    if looks_like_url(text):
        payload_kind = "url"
        urls = extract_urls(text) or [text]
        result = url_risk_signals(urls, limit=1)
        for items in result["by_category"].values():
            for finding in items:
                findings.append(_map_url_finding(finding))
        if not findings and result["analyzed"]:
            findings.append(
                clean_finding(
                    category="link_analysis",
                    reliability=0.7,
                    source_name="rule:url_static",
                    title="QR destination URL showed no static phishing indicators",
                    summary="The URL encoded in the QR code passed local static checks only; live content and reputation were not verified.",
                    payload={"check": "qr_url_clean", "static_checks_only": True, "url_count": 1},
                )
            )
        indicators.extend(result["indicators"])
        detail = {
            "url": urls[0][:4096],
            "url_count": len(urls),
            "url_analysis": result["analyzed"][0] if result["analyzed"] else None,
        }
        findings.append(
            positive_finding(
                category="decoded_payload",
                severity=0.22,
                reliability=0.62,
                source_name="rule:qr_payload",
                title="QR code redirects to an external web destination",
                summary="QR codes that resolve to web links should be verified before opening; static checks alone cannot prove the destination is safe.",
                payload={"check": "qr_url_destination", "payload_kind": "url", "scheme": text.split(":", 1)[0].lower()[:12] if ":" in text else "bare"},
            )
        )
    elif text.lower().startswith("upi:"):
        payload_kind = "upi"
        payment = parse_upi_uri(text)
        if payment is None or payment.malformed:
            findings.append(
                positive_finding(
                    category="decoded_payload",
                    severity=0.42,
                    reliability=0.78,
                    source_name="rule:qr_payload",
                    title="QR code contains a malformed UPI payment request",
                    summary=(payment.error if payment else "UPI URI could not be parsed") or "Malformed UPI payment URI.",
                    payload={"check": "qr_upi_malformed", "payload_kind": "upi"},
                )
            )
        else:
            indicators.append(make_indicator("upi_id", payment.payee_address, payment.payee_address))
            assessment = assess_upi_payment(payment)
            for check in assessment.get("suspicious_checks", []):
                findings.append(
                    positive_finding(
                        category="decoded_payload",
                        severity=float(check.get("severity", 0.45)),
                        reliability=float(check.get("reliability", 0.75)),
                        source_name="rule:upi_static",
                        title=str(check.get("title", "Suspicious UPI QR payment request"))[:250],
                        summary=str(check.get("detail", ""))[:1500],
                        payload={
                            "check": check.get("check"),
                            "payload_kind": "upi",
                            "payee_address": payment.payee_address,
                            "amount": payment.amount or None,
                            "note": assessment.get("note"),
                        },
                    )
                )
            if not assessment.get("suspicious_checks"):
                findings.append(
                    clean_finding(
                        category="decoded_payload",
                        reliability=0.66,
                        source_name="rule:qr_payload",
                        title="UPI payment request has no obvious static scam indicators",
                        summary="UPI details are attacker-controlled text; this is not confirmation the payee is legitimate. No bank or PSP was contacted.",
                        payload={"check": "qr_upi_no_static_flag", "payload_kind": "upi", "payee_address": payment.payee_address},
                    )
                )
            detail = {"payee_address": payment.payee_address, "amount": payment.amount or None, "malformed": False}
    elif text.lower().startswith(("mailto:", "tel:", "smsto:", "matmsg:", "wifi:", "mecard:", "begin:vcard")):
        payload_kind = "contact_or_config"
        lowered = text.lower()
        if lowered.startswith(("mailto:", "tel:", "smsto:")):
            for address in extract_emails(text):
                indicators.append(make_indicator("email_address", address, address))
            for phone in extract_phones(text):
                indicators.append(make_indicator("phone_number", phone, phone))
        findings.append(
            clean_finding(
                category="decoded_payload",
                reliability=0.62,
                source_name="rule:qr_payload",
                title="QR code contains a contact or device-configuration payload",
                summary=f"Payload type '{text.split(':', 1)[0].lower()}' was detected; verify the destination before acting on it.",
                payload={"check": "qr_structured_payload", "payload_kind": payload_kind},
            )
        )
        detail = {"payload_kind": payload_kind}
    else:
        hits = _text_scam_findings(text)
        if hits:
            findings.extend(hits)
        else:
            findings.append(
                clean_finding(
                    category="decoded_payload",
                    reliability=0.62,
                    source_name="rule:qr_text",
                    title="QR payload is plain text without known scam keywords",
                    summary="No known scam terms matched the decoded text.",
                    payload={"check": "qr_text_clean", "payload_kind": "text"},
                )
            )
        for address in extract_emails(text):
            indicators.append(make_indicator("email_address", address, address))

    if not findings:
        findings.append(
            gap_finding(
                category="decoded_payload",
                reliability=0.8,
                source_name="rule:qr_payload",
                title="QR payload could not be classified",
                summary="The decoded payload did not match URL, UPI, contact or text patterns.",
                payload={"check": "qr_unclassified"},
            )
        )

    digest = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()
    indicators.append(make_indicator("qr_payload_hash", f"sha256:{digest}", "QR payload"))
    normalized: dict[str, Any] = {
        "payload_kind": payload_kind,
        "payload_excerpt": text[:500],
        "payload_length": len(text),
        "payload_sha256": digest,
        "destination": detail,
        "static_analysis_only": True,
        "network_fetch_performed": False,
    }
    return DetectionResult(
        artifact_type="qr",
        normalized_artifact=normalized,
        findings=findings,
        extracted_indicators=dedupe_indicators(indicators),
        warnings=warnings,
        module_versions=dict(C.MODULE_VERSIONS),
    )


__all__ = ["MAX_QR_PAYLOAD_LENGTH", "analyze_qr"]
