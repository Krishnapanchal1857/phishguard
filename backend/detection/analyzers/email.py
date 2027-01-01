"""Email (.eml / raw message) analyzer.

Deterministic and offline: parses headers and MIME structure with strict bounds, checks
authentication results that are present in the message, extracts URLs and attachments,
and runs the URL and file analyzers on them. No remote content is ever loaded.
"""

from __future__ import annotations

import hashlib
import html
import re
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser
from email.utils import getaddresses
from typing import Any

import detection.constants as C
from detection.analyzers._common import (
    extract_urls,
    make_indicator,
    url_risk_signals,
)
from detection.analyzers.file import analyze_file
from detection.normalization import (
    clean_finding,
    dedupe_indicators,
    gap_finding,
    is_official_brand_domain,
    match_keyword_groups,
    positive_finding,
)
from schemas.detection import DetectionResult, ExtractedIndicator, Finding

MAX_RAW_BYTES = 10 * 1024 * 1024
MAX_PARTS = 50
MAX_DEPTH = 10
MAX_ATTACHMENTS = 10
MAX_ATTACHMENT_BYTES = 25 * 1024 * 1024
MAX_BODY_CHARS = 200_000
MAX_HEADER_VALUE = 4000

_TAG_RE = re.compile(r"<[^>]+>")
_STYLE_RE = re.compile(r"(?is)<(script|style)[^>]*>.*?</\1>")
_AUTH_RESULT_RE = re.compile(r"(?i)\b(spf|dkim|dmarc)\s*=\s*([a-z]+)")
_HTML_TAGS = re.compile(r"<[a-z][^>]*>", re.I)


def _decode_part(part: Message) -> bytes:
    try:
        payload = part.get_payload(decode=True)
    except Exception:
        payload = None
    if isinstance(payload, bytes):
        return payload
    try:
        raw = part.get_payload()
    except Exception:
        return b""
    if isinstance(raw, str):
        return raw.encode("utf-8", errors="replace")
    return b""


def _html_to_text(markup: str) -> str:
    text = _STYLE_RE.sub(" ", markup)
    text = re.sub(r"(?i)<br\s*/?>|</p>|</div>|</tr>|</li>", "\n", text)
    text = _TAG_RE.sub(" ", text)
    return html.unescape(text)


def _header(message: Message, name: str) -> str:
    try:
        raw = message.get(name)
        if raw is None:
            return ""
        return str(raw).replace("\r", " ").replace("\n", " ").strip()[:MAX_HEADER_VALUE]
    except Exception:
        return ""


def _addresses(message: Message, header: str) -> list[tuple[str, str]]:
    values = message.get_all(header, []) or []
    pairs: list[tuple[str, str]] = []
    for value in values:
        try:
            for name, addr in getaddresses([str(value)]):
                addr = (addr or "").strip().lower()
                if addr and "@" in addr:
                    pairs.append((str(name or "").strip()[:200], addr[:320]))
        except Exception:
            continue
    return pairs[:20]


def _email_domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip().lower() if "@" in address else ""


def _domain_matches_brand(domain: str, brands: list[str]) -> list[str]:
    matched: list[str] = []
    if not domain:
        return matched
    lower = domain.lower()
    for brand in brands:
        if brand in lower and not is_official_brand_domain(brand, lower):
            matched.append(brand)
    return matched


def _brands_in(text: str) -> list[str]:
    lowered = (text or "").lower()
    return [brand for brand in C.BRAND_DOMAINS if brand in lowered]


def _auth_results(message: Message) -> dict[str, str]:
    combined = " ".join(
        [_header(message, "Authentication-Results"), _header(message, "ARC-Authentication-Results")]
    )
    results: dict[str, str] = {}
    for mech, verdict in _AUTH_RESULT_RE.findall(combined):
        key = mech.lower()
        if key not in results or results[key] == "none":
            results[key] = verdict.lower()
    received_spf = _header(message, "Received-SPF").lower()
    if received_spf and "spf" not in results:
        token = received_spf.split(None, 1)[0].strip(":; ") if received_spf else ""
        if token in {"pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"}:
            results["spf"] = token
    return results


def _walk_bounded(message: Message) -> tuple[list[tuple[int, Message]], bool, bool]:
    """Return (parts[(depth, part)], too_many_parts, too_deep)."""
    parts: list[tuple[int, Message]] = []
    stack: list[tuple[int, Message]] = [(1, message)]
    too_deep = False
    while stack:
        depth, part = stack.pop()
        parts.append((depth, part))
        if depth > MAX_DEPTH:
            too_deep = True
            continue
        if part.is_multipart():
            try:
                children = list(part.get_payload() or [])
            except Exception:
                children = []
            if depth + 1 > MAX_DEPTH:
                too_deep = True
                continue
            for child in children:
                if isinstance(child, Message):
                    stack.append((depth + 1, child))
            if len(parts) > MAX_PARTS * 2:
                break
    return parts[:MAX_PARTS], len(parts) > MAX_PARTS, too_deep


def analyze_email(raw: str | bytes) -> DetectionResult:
    """Analyze a raw RFC 822 email. Raises ValueError for invalid/oversize input."""
    if isinstance(raw, str):
        data = raw.encode("utf-8", errors="replace")
    elif isinstance(raw, (bytes, bytearray)):
        data = bytes(raw)
    else:
        raise ValueError("Email input must be raw text or bytes")
    if not data.strip():
        raise ValueError("Email input is empty")
    if len(data) > MAX_RAW_BYTES:
        raise ValueError(f"Email exceeds {MAX_RAW_BYTES} bytes")

    warnings: list[str] = []
    findings: list[Finding] = []
    indicators: list[ExtractedIndicator] = []
    try:
        message = BytesParser(policy=policy.default).parsebytes(data)
    except Exception as exc:  # extremely malformed input
        return DetectionResult(
            artifact_type="email",
            normalized_artifact={"parse_error": str(exc)[:300], "raw_sha256": hashlib.sha256(data).hexdigest()},
            findings=[
                gap_finding(
                    category="email_auth",
                    reliability=0.9,
                    source_name="rule:email_parse",
                    title="Email could not be parsed",
                    summary="The submitted content could not be parsed as an email message; no content checks ran.",
                    payload={"check": "mime_parse", "error": str(exc)[:200]},
                )
            ],
            extracted_indicators=[],
            warnings=["The email could not be parsed; results are inconclusive."],
            module_versions=dict(C.MODULE_VERSIONS),
        )

    parts, too_many_parts, too_deep = _walk_bounded(message)
    if too_many_parts or too_deep:
        warnings.append("Email MIME structure exceeded inspection limits; some parts were not inspected.")

    headers = {
        "from": _header(message, "From"),
        "reply_to": _header(message, "Reply-To"),
        "return_path": _header(message, "Return-Path"),
        "subject": _header(message, "Subject"),
        "date": _header(message, "Date"),
        "message_id": _header(message, "Message-ID"),
        "to": _header(message, "To"),
        "list_unsubscribe": _header(message, "List-Unsubscribe")[:200],
    }
    from_pairs = _addresses(message, "From")
    reply_pairs = _addresses(message, "Reply-To")
    return_pairs = _addresses(message, "Return-Path")
    from_name, from_addr = from_pairs[0] if from_pairs else ("", "")
    from_domain = _email_domain(from_addr)
    reply_addr = reply_pairs[0][1] if reply_pairs else ""
    reply_domain = _email_domain(reply_addr)
    return_addr = return_pairs[0][1] if return_pairs else ""
    return_domain = _email_domain(return_addr)

    if from_addr:
        indicators.append(make_indicator("email_address", from_addr, from_addr))
    if from_domain:
        indicators.append(make_indicator("domain", from_domain, from_domain))
    if reply_addr and reply_addr != from_addr:
        indicators.append(make_indicator("email_address", reply_addr, reply_addr))
    if reply_domain and reply_domain != from_domain:
        indicators.append(make_indicator("domain", reply_domain, reply_domain))

    has_headers = bool(message.keys())
    if not has_headers or not from_addr:
        warnings.append("Pasted email lacks full headers; SPF, DKIM and DMARC authentication cannot be verified.")

    # --- Bodies and attachments -------------------------------------------
    body_texts: list[str] = []
    html_seen = False
    attachments: list[dict[str, Any]] = []
    for _depth, part in parts:
        if part.is_multipart():
            continue
        content_type = (part.get_content_type() or "").lower()
        disposition = (part.get_content_disposition() or "").lower()
        filename = part.get_filename()
        payload = _decode_part(part)
        if disposition == "attachment" or (filename and content_type not in {"text/plain", "text/html"}):
            if len(attachments) < MAX_ATTACHMENTS and payload:
                attachments.append(
                    {
                        "filename": str(filename or "attachment.bin")[:200],
                        "content_type": content_type[:100],
                        "size": len(payload),
                        "data": payload[:MAX_ATTACHMENT_BYTES],
                    }
                )
            elif len(attachments) >= MAX_ATTACHMENTS:
                warnings.append("Attachment limit reached; extra attachments were not inspected.")
            continue
        if content_type == "text/plain":
            charset = part.get_content_charset() or "utf-8"
            try:
                body_texts.append(payload.decode(charset, errors="replace")[:MAX_BODY_CHARS])
            except LookupError:
                body_texts.append(payload.decode("utf-8", errors="replace")[:MAX_BODY_CHARS])
        elif content_type == "text/html":
            html_seen = True
            charset = part.get_content_charset() or "utf-8"
            try:
                markup = payload.decode(charset, errors="replace")[:MAX_BODY_CHARS]
            except LookupError:
                markup = payload.decode("utf-8", errors="replace")[:MAX_BODY_CHARS]
            body_texts.append(_html_to_text(markup)[:MAX_BODY_CHARS])
    body_text = "\n".join(body_texts)[:MAX_BODY_CHARS]
    combined_text = f"{headers['subject']}\n{body_text}"
    if not body_text.strip() and not attachments:
        warnings.append("Email has no extractable text body.")
        findings.append(
            gap_finding(
                category="content_social_engineering",
                reliability=0.7,
                source_name="rule:email_content",
                title="Email body text could not be extracted",
                summary="No text/plain or text/html body was found, so content checks did not run.",
                payload={"check": "body_extraction", "html_seen": html_seen},
            )
        )

    # --- Email authentication checks --------------------------------------
    auth = _auth_results(message)
    if not auth:
        findings.append(
            gap_finding(
                category="email_auth",
                reliability=0.85,
                source_name="rule:email_auth",
                title="Email authentication results were not available",
                summary="No Authentication-Results or Received-SPF header was present; SPF, DKIM and DMARC are unverified for this message.",
                payload={"check": "email_auth_headers", "spf": None, "dkim": None, "dmarc": None, "headers_present": False},
            )
        )
    else:
        failing = {k: v for k, v in auth.items() if v in {"fail", "softfail", "permerror"}}
        passing = {k: v for k, v in auth.items() if v == "pass"}
        if failing:
            findings.append(
                positive_finding(
                    category="email_auth",
                    severity=0.68 if "dmarc" in failing or "dkim" in failing else 0.55,
                    reliability=0.86,
                    source_name="rule:email_auth",
                    title="Email authentication failure reported in message headers",
                    summary="Header-reported authentication results include failures: "
                    + ", ".join(f"{k.upper()}={v}" for k, v in sorted(failing.items())),
                    payload={"check": "email_auth_fail", "results": auth, "failing": sorted(failing)},
                )
            )
        elif "spf" in passing or "dkim" in passing or "dmarc" in passing:
            findings.append(
                clean_finding(
                    category="email_auth",
                    reliability=0.8,
                    source_name="rule:email_auth",
                    title="Header-reported email authentication passed",
                    summary="Authentication-Results/Received-SPF headers report passing checks: "
                    + ", ".join(f"{k.upper()}={v}" for k, v in sorted(auth.items())),
                    payload={"check": "email_auth_pass", "results": auth, "source": "message_headers_unverified"},
                )
            )
        else:
            findings.append(
                gap_finding(
                    category="email_auth",
                    reliability=0.7,
                    source_name="rule:email_auth",
                    title="Email authentication results were inconclusive",
                    summary="Authentication headers were present but contained no clear pass or fail verdict.",
                    payload={"check": "email_auth_inconclusive", "results": auth},
                )
            )

    if from_addr and from_domain and from_domain in C.SHORTENER_DOMAINS:
        findings.append(
            positive_finding(
                category="email_auth",
                severity=0.35,
                reliability=0.7,
                source_name="rule:email_auth",
                title="Sender address uses a URL-shortener or redirect domain",
                summary=f"The From domain '{from_domain}' is a redirect/shortener domain, not a normal mailbox domain.",
                payload={"check": "sender_redirect_domain", "from_domain": from_domain},
            )
        )

    # Reply-To / Return-Path domain mismatch (alignment heuristic).
    if from_domain and reply_domain and reply_domain != from_domain:
        findings.append(
            positive_finding(
                category="content_social_engineering",
                severity=0.34,
                reliability=0.72,
                source_name="rule:email_auth",
                title="Reply-To domain differs from the From domain",
                summary=f"From domain '{from_domain}' differs from Reply-To domain '{reply_domain}'.",
                payload={"check": "reply_to_mismatch", "from_domain": from_domain, "reply_to_domain": reply_domain},
            )
        )
    if from_domain and return_domain and return_domain != from_domain:
        findings.append(
            positive_finding(
                category="content_social_engineering",
                severity=0.28,
                reliability=0.68,
                source_name="rule:email_auth",
                title="Return-Path domain differs from the From domain",
                summary=f"From domain '{from_domain}' differs from Return-Path domain '{return_domain}'.",
                payload={"check": "return_path_mismatch", "from_domain": from_domain, "return_path_domain": return_domain},
            )
        )

    # --- Content / social engineering -------------------------------------
    keyword_groups = match_keyword_groups(combined_text)
    for group in keyword_groups:
        findings.append(
            positive_finding(
                category="content_social_engineering",
                severity=float(group["severity"]),
                reliability=float(group["reliability"]),
                source_name="rule:keyword_pack",
                title=str(group["title"]),
                summary="Email matched the " + str(group["group"]).replace("_", " ") + " keyword pack.",
                payload={
                    "finding_id": f"kw:{group['group']}:{hashlib.sha256(combined_text.encode('utf-8', errors='replace')).hexdigest()[:12]}",
                    "group": group["group"],
                    "matched_terms": list(group["matched_terms"])[:12],
                    "keyword_pack_version": C.KEYWORD_PACK_VERSION,
                },
            )
        )
    composite_hits = sorted({g["group"] for g in keyword_groups} & {"credential_otp_request", "kyc_update", "account_block_threat", "payment_request", "collect_request_framing"})
    if len(composite_hits) >= 2:
        findings.append(
            positive_finding(
                category="content_social_engineering",
                severity=0.68,
                reliability=0.82,
                source_name="rule:composite_theme",
                title="Email combines multiple social-engineering themes",
                summary="The message combines: " + ", ".join(composite_hits) + ".",
                payload={"check": "composite_themes", "themes": composite_hits},
            )
        )

    # --- Brand impersonation ----------------------------------------------
    brands_in_subject = _brands_in(headers["subject"])[:8]
    brands_in_body = _brands_in(body_text)[:8]
    from_brands = _brands_in(from_name)[:8]
    sender_lookalike = _domain_matches_brand(from_domain, brands_in_subject + brands_in_body + from_brands)
    if brands_in_subject and from_domain:
        unowned = [b for b in brands_in_subject if not is_official_brand_domain(b, from_domain)]
        if unowned:
            findings.append(
                positive_finding(
                    category="content_social_engineering",
                    severity=0.56,
                    reliability=0.76,
                    source_name="rule:brand_match",
                    title="Brand referenced in subject does not match the sender domain",
                    summary=f"Subject references brand(s) {', '.join(unowned[:4])} but the sender domain is '{from_domain}'.",
                    payload={"check": "brand_sender_mismatch", "brands": unowned[:6], "from_domain": from_domain},
                )
            )
    if from_brands:
        unowned = [b for b in from_brands if not is_official_brand_domain(b, from_domain)]
        if unowned:
            findings.append(
                positive_finding(
                    category="content_social_engineering",
                    severity=0.58,
                    reliability=0.78,
                    source_name="rule:brand_match",
                    title="Sender display name impersonates a brand from an unaffiliated domain",
                    summary=f"Display name references {', '.join(unowned[:4])} but the sending domain is '{from_domain}'.",
                    payload={"check": "display_name_spoof", "brands": unowned[:6], "from_domain": from_domain, "display_name": from_name[:120]},
                )
            )
    if sender_lookalike:
        findings.append(
            positive_finding(
                category="brand_similarity",
                severity=0.55,
                reliability=0.74,
                source_name="rule:brand_match",
                title="Sender domain resembles a brand domain without being official",
                summary=f"Sender domain '{from_domain}' references {', '.join(sender_lookalike[:4])} but is not an official domain for it.",
                payload={"check": "sender_domain_lookalike", "brands": sender_lookalike[:6], "from_domain": from_domain},
            )
        )

    # --- Links -------------------------------------------------------------
    urls = extract_urls(combined_text, limit=25)
    if urls:
        link_result = url_risk_signals(urls)
        link_findings: list[Finding] = []
        for category, items in link_result["by_category"].items():
            for finding in items:
                if category == "brand_similarity":
                    link_findings.append(finding.model_copy(update={"category": "brand_similarity"}))
                else:
                    link_findings.append(finding.model_copy(update={"category": "link_analysis", "payload": {**finding.payload, "original_category": category}}))
        if link_findings:
            findings.extend(link_findings)
        elif link_result["analyzed"]:
            findings.append(
                clean_finding(
                    category="link_analysis",
                    reliability=0.7,
                    source_name="rule:url_static",
                    title="Embedded links showed no static phishing indicators",
                    summary=f"{len(link_result['analyzed'])} URL(s) analyzed statically; live content and reputation were not checked.",
                    payload={"check": "links_clean", "urls_analyzed": len(link_result["analyzed"]), "static_checks_only": True},
                )
            )
        indicators.extend(link_result["indicators"])
    else:
        findings.append(
            gap_finding(
                category="link_analysis",
                reliability=0.7,
                source_name="rule:url_static",
                title="No links were found in the email",
                summary="No URL was present to analyze.",
                payload={"check": "no_links_present", "url_count": 0},
            )
        )

    # --- Attachments -------------------------------------------------------
    attachment_meta: list[dict[str, Any]] = []
    attachment_positives = 0
    for item in attachments:
        try:
            file_result = analyze_file(item["data"], item["filename"])
        except Exception as exc:
            attachment_meta.append({"filename": item["filename"], "content_type": item["content_type"], "size": item["size"], "analysis_error": type(exc).__name__})
            continue
        positives = [f for f in file_result.findings if f.is_positive and not f.is_clean_check and not f.is_coverage_gap]
        attachment_meta.append(
            {
                "filename": item["filename"],
                "content_type": item["content_type"],
                "size": item["size"],
                "sha256": file_result.normalized_artifact.get("sha256"),
                "positive_findings": len(positives),
                "max_severity": max((float(f.severity) for f in positives), default=0.0),
            }
        )
        for finding in positives[:12]:
            attachment_positives += 1
            findings.append(
                finding.model_copy(
                    update={
                        "category": "attachment_analysis",
                        "payload": {**finding.payload, "attachment_filename": item["filename"][:120], "original_category": finding.category},
                    }
                )
            )
        indicators.extend(file_result.extracted_indicators[:10])
    if attachments:
        if attachment_positives == 0:
            findings.append(
                clean_finding(
                    category="attachment_analysis",
                    reliability=0.68,
                    source_name="rule:file_static",
                    title="Attachments showed no static risk indicators",
                    summary=f"{len(attachments)} attachment(s) were inspected statically; sandbox detonation was not run.",
                    payload={"check": "attachments_clean", "attachment_count": len(attachments), "sandbox_run": False},
                )
            )
    elif not too_many_parts:
        findings.append(
            gap_finding(
                category="attachment_analysis",
                reliability=0.65,
                source_name="rule:file_static",
                title="Email has no attachments",
                summary="No attachment was present to inspect.",
                payload={"check": "no_attachments"},
            )
        )

    # --- Normalized artifact / indicators ---------------------------------
    raw_sha256 = hashlib.sha256(data).hexdigest()
    normalized: dict[str, Any] = {
        "headers": headers,
        "from": {"name": from_name, "address": from_addr, "domain": from_domain},
        "reply_to": {"address": reply_addr, "domain": reply_domain},
        "return_path": {"address": return_addr, "domain": return_domain},
        "authentication_results": auth,
        "body_excerpt": body_text[:1200],
        "body_length": len(body_text),
        "html_present": html_seen,
        "urls": urls,
        "attachments": attachment_meta,
        "keyword_groups": [(g["group"], list(g["matched_terms"])[:8]) for g in keyword_groups],
        "part_count": len(parts),
        "mime_limits_exceeded": bool(too_many_parts or too_deep),
        "raw_sha256": raw_sha256,
        "raw_size": len(data),
        "static_analysis_only": True,
        "remote_content_loaded": False,
    }
    return DetectionResult(
        artifact_type="email",
        normalized_artifact=normalized,
        findings=findings,
        extracted_indicators=dedupe_indicators(indicators),
        warnings=warnings[:20],
        module_versions=dict(C.MODULE_VERSIONS),
    )


__all__ = ["MAX_RAW_BYTES", "analyze_email"]
