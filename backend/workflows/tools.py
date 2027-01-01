"""Deterministic tool implementations used by the investigation runner.

Every function here is pure computation (or sandbox-only network I/O) and returns structured
findings/indicators. Persistence happens in ``workflows.runner`` so each tool call is
recorded as a ``tool_executions`` row with provenance.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

import detection.constants as C
from detection.analyzers import analyze_email, analyze_file, analyze_message, analyze_qr, analyze_url
from detection.normalization import dedupe_indicators, gap_finding, make_indicator, positive_finding
from detection.url_analyzer import analyze_url as analyze_url_static
from schemas.detection import DetectionResult, ExtractedIndicator, Finding
from schemas.intelligence import ProviderResult
from services.rules import test_rule
from services.intelligence_service import provider_to_finding

PRIMARY_CATEGORY: dict[str, str] = {
    "url": "url_structure",
    "email": "content_social_engineering",
    "message": "content_social_engineering",
    "qr": "decoded_payload",
    "file": "file_static",
}

TI_SUPPORTED_TYPES = ("url", "domain", "ip", "file_hash")
MAX_TI_INDICATORS = 12
MAX_RULE_FINDINGS = 25
MAX_FINDINGS_PER_ANALYSIS = 150
MAX_QR_CANDIDATES = 5


class ToolInputError(ValueError):
    """Raised when a tool's input cannot be processed (recorded as a failed tool call)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


class SandboxUnavailable(RuntimeError):
    """Raised when live sandbox fetching is disabled/unavailable in this environment."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass
class AnalysisBundle:
    """Collected findings and indicators from one or more analyzer invocations."""

    findings: list[Finding] = field(default_factory=list)
    indicators: list[ExtractedIndicator] = field(default_factory=list)
    normalized: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
    module_versions: dict[str, str] = field(default_factory=dict)
    tools_used: list[str] = field(default_factory=list)

    def add_result(self, result: DetectionResult) -> None:
        remaining = MAX_FINDINGS_PER_ANALYSIS - len(self.findings)
        if remaining > 0:
            self.findings.extend(result.findings[:remaining])
        self.indicators.extend(result.extracted_indicators)
        self.warnings.extend(result.warnings)
        self.module_versions.update(result.module_versions)


def decode_text(raw: bytes) -> str:
    return raw.decode("utf-8", errors="replace")


def _fetch_summary(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "success": result.get("success"),
        "error_code": result.get("error_code"),
        "error_message": (result.get("error_message") or "")[:300] or None,
        "requested_url": result.get("requested_url"),
        "final_url": result.get("final_url"),
        "status_code": result.get("status_code"),
        "redirects": (result.get("redirects") or [])[:10],
        "tls": result.get("tls"),
        "content_type": result.get("content_type"),
        "ip_address": result.get("ip_address"),
        "body_bytes": result.get("body_bytes"),
        "body_sha256": result.get("body_sha256"),
        "truncated": result.get("truncated"),
        "elapsed_ms": result.get("elapsed_ms"),
    }


def sandbox_live_fetch_enabled(settings: Any) -> bool:
    flag = (os.environ.get("SANDBOX_LIVE_FETCH") or "").strip().lower()
    if flag in {"1", "true", "yes", "on"}:
        return True
    if flag in {"0", "false", "no", "off"}:
        return False
    return not bool(getattr(settings, "is_local_or_test", True))


async def run_sandbox_fetch(url: str, settings: Any) -> tuple[dict[str, Any], list[Finding], list[ExtractedIndicator]]:
    """Fetch a URL inside the bounded SSRF-safe fetcher and turn observations into findings."""
    if not sandbox_live_fetch_enabled(settings):
        raise SandboxUnavailable(
            "sandbox_fetch_disabled",
            "Live URL fetching is not enabled in this environment (local/test mode); the page was not fetched.",
        )
    from sandbox.fetch.fetcher import Fetcher

    fetcher = Fetcher.from_env(
        max_bytes=int(getattr(settings, "sandbox_max_response_bytes", 2097152)),
        total_timeout=float(getattr(settings, "sandbox_request_timeout_seconds", 30)),
    )
    result = await fetcher.fetch(url)
    data = result.to_dict()
    summary = _fetch_summary(data)
    findings: list[Finding] = []
    indicators: list[ExtractedIndicator] = []
    host_of = lambda value: (urlsplit(value).hostname or "").lower()  # noqa: E731

    if not result.success:
        findings.append(
            gap_finding(
                category="redirect_behavior",
                reliability=0.85,
                source_name="tool:sandbox.fetch_url",
                title="Sandbox could not complete the URL fetch",
                summary="The live page, redirect chain and TLS certificate could not be inspected: "
                + (result.error_code or "fetch_failed").replace("_", " ")
                + ".",
                payload={
                    "check": "sandbox_fetch",
                    "success": False,
                    "error_code": result.error_code,
                    "error_message": (result.error_message or "")[:200],
                    "requested_url": result.requested_url,
                },
            )
        )
        return summary, findings, indicators

    redirects = list(result.redirects)
    if result.final_url and result.final_url.lower() != url.lower():
        indicators.append(make_indicator("url", result.final_url[:4096], result.final_url[:4096]))
    if result.ip_address:
        indicators.append(make_indicator("ip", result.ip_address, result.ip_address))

    href_chain = [hop.url for hop in redirects] + ([result.final_url] if result.final_url else [])
    if redirects:
        findings.append(
            positive_finding(
                category="redirect_behavior",
                severity=0.28 if len(redirects) == 1 else 0.36,
                reliability=0.82,
                source_name="tool:sandbox.fetch_url",
                title=f"URL redirects {len(redirects)} time(s) before reaching its destination",
                summary="The live fetch followed a redirect chain: "
                + " -> ".join((urlsplit(item).hostname or item) for item in href_chain[:6]),
                payload={"check": "redirect_chain", "redirect_count": len(redirects), "redirects": summary["redirects"], "final_url": result.final_url},
            )
        )
    if redirects and result.final_url and host_of(result.final_url) != host_of(url):
        findings.append(
            positive_finding(
                category="redirect_behavior",
                severity=0.3,
                reliability=0.8,
                source_name="tool:sandbox.fetch_url",
                title="URL redirected to a different hostname",
                summary=f"The submitted host '{host_of(url)}' redirected to '{host_of(result.final_url)}'.",
                payload={"check": "cross_host_redirect", "from_host": host_of(url), "to_host": host_of(result.final_url)},
            )
        )
    if url.lower().startswith("https://"):
        if result.tls is None:
            findings.append(
                gap_finding(
                    category="redirect_behavior",
                    reliability=0.8,
                    source_name="tool:sandbox.fetch_url",
                    title="TLS certificate details were not captured",
                    summary="The HTTPS fetch completed without TLS certificate metadata; certificate trust was not assessed.",
                    payload={"check": "tls_metadata", "captured": False},
                )
            )
        elif not result.tls.verified:
            findings.append(
                positive_finding(
                    category="redirect_behavior",
                    severity=0.4,
                    reliability=0.78,
                    source_name="tool:sandbox.fetch_url",
                    title="TLS certificate did not verify",
                    summary="The server certificate chain could not be verified against trusted roots.",
                    payload={"check": "tls_verified", "verified": False, "issuer": result.tls.issuer, "subject": result.tls.subject},
                )
            )
        else:
            findings.append(
                Finding(
                    category="redirect_behavior",
                    severity=0.0,
                    reliability=0.78,
                    freshness=C.DEFAULT_FRESHNESS,
                    source_name="tool:sandbox.fetch_url",
                    title="TLS certificate verified and no unsafe redirect was observed",
                    summary="The HTTPS certificate chain verified against trusted roots.",
                    evidence_type="clean_check",
                    payload={"check": "tls_verified", "verified": True, "issuer": result.tls.issuer, "subject": result.tls.subject, "not_after": result.tls.not_after},
                    is_positive=False,
                    is_clean_check=True,
                )
            )
    if result.status_code is not None and result.status_code >= 400:
        findings.append(
            gap_finding(
                category="redirect_behavior",
                reliability=0.8,
                source_name="tool:sandbox.fetch_url",
                title=f"Final page returned HTTP {result.status_code}",
                summary="The destination answered with an error status, so page content could not be evaluated.",
                payload={"check": "http_status", "status_code": result.status_code, "final_url": result.final_url},
            )
        )
    excerpt = (result.body_text_excerpt or "").lower()
    if "password" in excerpt and ("<input" in excerpt or "type=\"password\"" in excerpt or "type='password'" in excerpt):
        findings.append(
            positive_finding(
                category="redirect_behavior",
                severity=0.5,
                reliability=0.8,
                source_name="tool:sandbox.fetch_url",
                title="Live page presents a password input form",
                summary="The fetched page asks for a password. Combined with lookalike domains this is a strong phishing signal; it is not proof the site is malicious by itself.",
                payload={"check": "login_form", "password_input": True, "final_url": result.final_url},
            )
        )
    return summary, findings, indicators


def analyze_primary(
    artifact_type: str, raw_bytes: bytes, metadata: dict[str, Any]
) -> AnalysisBundle:
    """Run the deterministic analyzer(s) for the primary artifact."""
    bundle = AnalysisBundle()
    if artifact_type == "url":
        bundle.tools_used.append("url.parse")
        try:
            result = analyze_url(decode_text(raw_bytes).strip())
        except (ValueError, Exception) as exc:  # noqa: BLE001
            raise ToolInputError("url_analysis_failed", str(exc)[:200]) from exc
        bundle.add_result(result)
        bundle.normalized = {
            "url": result.normalized_artifact.get("normalized_url"),
            "host": result.normalized_artifact.get("host"),
            "registrable_domain": result.normalized_artifact.get("registrable_domain"),
            "artifact_type": "url",
        }
        return bundle

    if artifact_type == "email":
        bundle.tools_used.append("email.parse_mime")
        result = analyze_email(raw_bytes)
        bundle.add_result(result)
        bundle.normalized = {
            "from": (result.normalized_artifact.get("from") or {}).get("domain"),
            "subject_present": bool((result.normalized_artifact.get("headers") or {}).get("subject")),
            "url_count": len(result.normalized_artifact.get("urls") or []),
            "attachment_count": len(result.normalized_artifact.get("attachments") or []),
            "artifact_type": "email",
        }
        return bundle

    if artifact_type == "message":
        bundle.tools_used.append("message.analyze_content")
        text = decode_text(raw_bytes)
        result = analyze_message(
            text,
            channel=str(metadata.get("channel") or "sms"),
            sender_hint=metadata.get("sender_hint"),
        )
        bundle.add_result(result)
        bundle.normalized = {
            "channel": result.normalized_artifact.get("channel"),
            "url_count": result.normalized_artifact.get("url_count"),
            "language": result.normalized_artifact.get("language"),
            "artifact_type": "message",
        }
        return bundle

    if artifact_type == "qr":
        bundle.tools_used.append("qr.decode")
        from sandbox.qr.decoder import decode_qr_bytes

        decoded_info = decode_qr_bytes(raw_bytes, metadata.get("filename"))
        payloads = decoded_info.get("decoded") or []
        bundle.normalized = {
            "artifact_type": "qr",
            "valid_image": decoded_info.get("valid_image"),
            "image_format": decoded_info.get("image_format"),
            "width": decoded_info.get("width"),
            "height": decoded_info.get("height"),
            "decode_engine": decoded_info.get("decode_engine"),
            "error_code": decoded_info.get("error_code"),
            "payload_count": len(payloads),
            "payloads": [
                {"payload_type": item.get("payload_type"), "length": item.get("length"), "payload_excerpt": str(item.get("payload") or "")[:300]}
                for item in payloads
            ],
        }
        if not payloads:
            bundle.findings.append(
                gap_finding(
                    category="decoded_payload",
                    reliability=0.85,
                    source_name="tool:qr.decode",
                    title="QR image could not be decoded",
                    summary="No QR payload could be decoded from the image ("
                    + str(decoded_info.get("error_code") or "no_qr_detected").replace("_", " ")
                    + "); no content, URL or payment checks could run.",
                    payload={
                        "check": "qr_decode",
                        "error_code": decoded_info.get("error_code") or "no_qr_detected",
                        "issues": (decoded_info.get("issues") or [])[:10],
                        "pillow_available": decoded_info.get("pillow_available"),
                        "cv2_available": decoded_info.get("cv2_available"),
                    },
                )
            )
            bundle.warnings.extend(str(i) for i in (decoded_info.get("issues") or [])[:5])
            return bundle
        for item in payloads[:MAX_QR_CANDIDATES]:
            payload = str(item.get("payload") or "")
            if not payload:
                continue
            try:
                result = analyze_qr(payload)
            except ValueError as exc:
                bundle.findings.append(
                    gap_finding(
                        category="decoded_payload",
                        reliability=0.8,
                        source_name="tool:qr.decode",
                        title="Decoded QR payload could not be analyzed",
                        summary=str(exc)[:300],
                        payload={"check": "qr_payload_analysis", "error": str(exc)[:200], "payload_type": item.get("payload_type")},
                    )
                )
                continue
            bundle.add_result(result)
            bundle.tools_used.append("qr.analyze_payload")
        return bundle

    if artifact_type == "file":
        bundle.tools_used.append("file.static_analyze")
        try:
            result = analyze_file(raw_bytes, metadata.get("filename"))
        except Exception as exc:  # noqa: BLE001
            raise ToolInputError("file_analysis_failed", str(exc)[:200]) from exc
        bundle.add_result(result)
        bundle.normalized = {
            "artifact_type": "file",
            "sha256": result.normalized_artifact.get("sha256"),
            "extension": result.normalized_artifact.get("extension"),
        }
        return bundle

    raise ToolInputError("unsupported_artifact_type", f"Unsupported artifact type: {artifact_type}")


def evaluate_org_rules(
    rules: list[dict[str, Any]], artifact_type: str, text: str
) -> list[Finding]:
    """Evaluate organization-defined detection rules against extracted artifact text."""
    findings: list[Finding] = []
    if not rules or not text:
        return findings
    category = PRIMARY_CATEGORY.get(artifact_type, "content_social_engineering")
    for rule in rules:
        if len(findings) >= MAX_RULE_FINDINGS:
            break
        if str(rule.get("artifact_type") or "") != artifact_type:
            continue
        try:
            result = test_rule(str(rule["rule_type"]), dict(rule.get("definition") or {}), text)
        except Exception:  # noqa: BLE001 - invalid legacy rule definitions are skipped
            continue
        if not result.matched:
            continue
        rule_key = str(rule.get("rule_key") or "org_rule")[:120]
        severity = float(rule.get("severity", 0.5))
        base_payload = {
            "check": "org_rule",
            "rule_key": rule_key,
            "rule_version": int(rule.get("version") or 1),
            "rule_type": rule.get("rule_type"),
            "match_count": int(result.match_count),
            "matches": [m.model_dump(mode="json") for m in result.matches[:8]],
            "finding_id": f"orgrule:{rule_key}:v{int(rule.get('version') or 1)}",
        }
        if rule.get("rule_type") == "allowlist":
            findings.append(
                Finding(
                    category=category,
                    severity=0.0,
                    reliability=0.6,
                    freshness=C.DEFAULT_FRESHNESS,
                    source_name=f"rule:org:{rule_key}"[:128],
                    title="Organization allowlist rule matched this artifact",
                    summary="An organization-defined allowlist rule matched. This is a local tuning signal, not proof of safety.",
                    evidence_type="clean_check",
                    payload=base_payload,
                    is_positive=False,
                    is_clean_check=True,
                )
            )
            continue
        if rule.get("rule_type") == "heuristic_weight" and result.score is not None:
            severity = max(0.05, min(1.0, float(result.score)))
        findings.append(
            positive_finding(
                category=category,
                severity=max(0.05, min(1.0, severity)),
                reliability=0.8,
                source_name=f"rule:org:{rule_key}"[:128],
                title=f"Organization rule '{rule_key}' matched"[:250],
                summary=f"Organization detection rule '{rule_key}' matched {result.match_count} time(s) in the artifact.",
                payload=base_payload,
            )
        )
    return findings


async def lookup_threat_intel(
    indicators: list[ExtractedIndicator], registry: Any
) -> list[tuple[ExtractedIndicator, list[ProviderResult]]]:
    """Query all supporting providers for a bounded set of indicators (deduplicated)."""
    seen: set[tuple[str, str]] = set()
    outputs: list[tuple[ExtractedIndicator, list[ProviderResult]]] = []
    count = 0
    for indicator in indicators:
        if indicator.indicator_type not in TI_SUPPORTED_TYPES:
            continue
        key = (indicator.indicator_type, indicator.value.lower())
        if key in seen:
            continue
        seen.add(key)
        try:
            results = await registry.lookup(indicator.indicator_type, indicator.value)
        except ValueError:
            continue
        except Exception as exc:  # noqa: BLE001 - registry failures become explicit gaps
            results = [
                ProviderResult(
                    provider_key="registry",
                    provider_version="0",
                    indicator_type=indicator.indicator_type,
                    verdict="error",
                    error_code=type(exc).__name__,
                    summary=f"Threat-intelligence registry failed: {type(exc).__name__}",
                    reliability_hint=0.5,
                )
            ]
        outputs.append((indicator, list(results)))
        count += 1
        if count >= MAX_TI_INDICATORS:
            break
    return outputs


def provider_findings(
    pairs: list[tuple[ExtractedIndicator, list[ProviderResult]]], indicator_ids: dict[str, str]
) -> list[Finding]:
    """Convert provider results into findings (with indicator ids injected into payloads)."""
    findings: list[Finding] = []
    index = 0
    for indicator, results in pairs:
        indicator_id = indicator_ids.get(indicator.value.lower())
        for result in results:
            finding = provider_to_finding(result, _IndicatorRef(indicator, indicator_id), index)
            index += 1
            if finding is not None:
                findings.append(finding)
    return findings


@dataclass
class _IndicatorRef:
    """Adapter exposing the attributes ``provider_to_finding`` reads from an Indicator row."""

    indicator: ExtractedIndicator
    id: str | None

    @property
    def indicator_type(self) -> str:
        return self.indicator.indicator_type

    @property
    def value_normalized(self) -> str:
        return self.indicator.value

    @property
    def display_value(self) -> str:
        return self.indicator.display_value or self.indicator.value


def digest_json(value: Any, limit: int = 6000) -> tuple[str, Any]:
    """Return (sha256, redacted+truncated JSON-safe preview) for a tool input/output."""
    from services.audit import sanitize_metadata

    safe = sanitize_metadata(value if isinstance(value, dict) else {"value": value})
    encoded = json.dumps(safe, sort_keys=True, default=str, ensure_ascii=False)
    digest = hashlib.sha256(encoded.encode("utf-8", errors="replace")).hexdigest()
    if len(encoded) > limit:
        encoded = encoded[:limit] + "…[truncated]"
    preview = {k: v for k, v in safe.items()} if isinstance(safe, dict) else {"value": safe}
    if len(json.dumps(preview, default=str)) > limit:
        preview = {"truncated": True, "preview": encoded[:limit]}
    return digest, preview


__all__ = [
    "AnalysisBundle",
    "MAX_TI_INDICATORS",
    "PRIMARY_CATEGORY",
    "SandboxUnavailable",
    "TI_SUPPORTED_TYPES",
    "ToolInputError",
    "analyze_primary",
    "analyze_url_static",
    "decode_text",
    "digest_json",
    "evaluate_org_rules",
    "lookup_threat_intel",
    "provider_findings",
    "run_sandbox_fetch",
    "sandbox_live_fetch_enabled",
]
