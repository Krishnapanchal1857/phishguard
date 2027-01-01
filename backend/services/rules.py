"""Organization detection-rule evaluation (docs/02 §7.6).

Rules are data, not code: keyword sets, bounded regular expressions, brand terms,
heuristic weights and allowlists. Evaluation is deterministic, bounded in time and
never executes user-supplied code. System rules are immutable; organizations add
their own tuning rules.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any

from api.errors import ProblemError

MAX_PATTERN_LENGTH = 500
MAX_SAMPLE_LENGTH = 20_000
MAX_MATCHES = 100
MAX_TERMS = 200
MAX_TERM_LENGTH = 200

_RULE_TYPES = {"keyword", "regex", "heuristic_weight", "brand_term", "allowlist"}


@dataclass
class RuleMatch:
    start: int
    end: int
    excerpt: str
    term: str | None = None
    pattern: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "term": self.term,
            "pattern": self.pattern,
            "start": self.start,
            "end": self.end,
            "excerpt": self.excerpt,
        }


@dataclass
class RuleTestResult:
    matched: bool
    matches: list[RuleMatch] = field(default_factory=list)
    match_count: int = 0
    score: float | None = None
    duration_ms: float = 0.0
    truncated: bool = False


def _terms(definition: dict[str, Any], key: str = "terms") -> list[str]:
    raw = definition.get(key) or definition.get("keywords") or []
    if isinstance(raw, str):
        raw = [raw]
    if not isinstance(raw, list):
        raise ProblemError(422, "invalid_rule_definition", "Invalid rule definition", "terms must be a list of strings.")
    out: list[str] = []
    for item in raw[:MAX_TERMS]:
        text = str(item).strip()
        if text:
            if len(text) > MAX_TERM_LENGTH:
                raise ProblemError(422, "invalid_rule_definition", "Invalid rule definition", "A term exceeds 200 characters.")
            out.append(text)
    return out


def _flags(definition: dict[str, Any]) -> int:
    raw = str(definition.get("flags") or "").lower()
    value = 0
    if "i" in raw:
        value |= re.IGNORECASE
    if "m" in raw:
        value |= re.MULTILINE
    if "s" in raw:
        value |= re.DOTALL
    return value


def compile_pattern(pattern: str, flags: int = 0) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN_LENGTH:
        raise ProblemError(
            422,
            "invalid_rule_definition",
            "Invalid rule definition",
            f"Regex patterns must be 1-{MAX_PATTERN_LENGTH} characters.",
        )
    # Reject nested quantifiers that are a common catastrophic-backtracking source.
    if re.search(r"\([^)]*[+*]\)[+*?{]", pattern):
        raise ProblemError(
            422,
            "unsafe_regex",
            "Unsafe regular expression",
            "Nested quantifiers are not allowed in detection-rule patterns.",
        )
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise ProblemError(422, "invalid_regex", "Invalid regular expression", str(exc)[:200]) from exc


def validate_definition(rule_type: str, definition: dict[str, Any]) -> None:
    if rule_type not in _RULE_TYPES:
        raise ProblemError(422, "invalid_rule_type", "Invalid rule type", "Unsupported rule_type.")
    if not isinstance(definition, dict):
        raise ProblemError(422, "invalid_rule_definition", "Invalid rule definition", "definition must be an object.")
    if rule_type in {"keyword", "brand_term"}:
        terms = _terms(definition)
        if not terms:
            raise ProblemError(422, "invalid_rule_definition", "Invalid rule definition", "At least one term is required.")
    elif rule_type == "regex":
        compile_pattern(str(definition.get("pattern") or ""), _flags(definition))
    elif rule_type == "heuristic_weight":
        weight = definition.get("weight", 0.5)
        try:
            w = float(weight)
        except (TypeError, ValueError) as exc:
            raise ProblemError(422, "invalid_rule_definition", "Invalid rule definition", "weight must be numeric.") from exc
        if not (0.0 <= w <= 1.0):
            raise ProblemError(422, "invalid_rule_definition", "Invalid rule definition", "weight must be between 0 and 1.")
    elif rule_type == "allowlist":
        for key in ("domains", "emails", "hashes", "terms"):
            value = definition.get(key)
            if value is not None and not isinstance(value, list):
                raise ProblemError(422, "invalid_rule_definition", "Invalid rule definition", f"{key} must be a list.")


def _excerpt(sample: str, start: int, end: int, radius: int = 40) -> str:
    left = max(0, start - radius)
    right = min(len(sample), end + radius)
    return sample[left:right].replace("\n", " ")[:200]


def test_rule(rule_type: str, definition: dict[str, Any], sample_text: str) -> RuleTestResult:
    validate_definition(rule_type, definition)
    sample = sample_text[:MAX_SAMPLE_LENGTH]
    truncated = len(sample_text) > MAX_SAMPLE_LENGTH
    started = time.perf_counter()
    matches: list[RuleMatch] = []
    score: float | None = None
    matched = False

    if rule_type in {"keyword", "brand_term"}:
        case_sensitive = bool(definition.get("case_sensitive", False))
        haystack = sample if case_sensitive else sample.lower()
        terms = _terms(definition)
        for term in terms:
            needle = term if case_sensitive else term.lower()
            start_at = 0
            while len(matches) < MAX_MATCHES:
                idx = haystack.find(needle, start_at)
                if idx < 0:
                    break
                matches.append(RuleMatch(idx, idx + len(needle), _excerpt(sample, idx, idx + len(needle)), term=term))
                start_at = idx + max(1, len(needle))
        mode = str(definition.get("match") or "any").lower()
        if mode == "all":
            found_terms = {m.term for m in matches}
            matched = all(term in found_terms for term in terms)
        else:
            matched = bool(matches)
    elif rule_type == "regex":
        pattern_text = str(definition.get("pattern") or "")
        regex = compile_pattern(pattern_text, _flags(definition))
        for m in regex.finditer(sample):
            if len(matches) >= MAX_MATCHES:
                break
            start, end = m.span()
            matches.append(RuleMatch(start, end, _excerpt(sample, start, end), pattern=pattern_text))
        matched = bool(matches)
    elif rule_type == "heuristic_weight":
        signals = definition.get("signals") or definition.get("signal") or definition.get("terms") or []
        if isinstance(signals, str):
            signals = [signals]
        lowered = sample.lower()
        hits = [str(s) for s in signals if str(s).strip() and str(s).lower() in lowered]
        for hit in hits[:MAX_MATCHES]:
            idx = lowered.find(hit.lower())
            matches.append(RuleMatch(idx, idx + len(hit), _excerpt(sample, idx, idx + len(hit)), term=hit))
        matched = bool(hits)
        score = float(definition.get("weight", 0.5)) if matched else 0.0
    elif rule_type == "allowlist":
        lowered = sample.lower()
        for key in ("domains", "emails", "hashes", "terms"):
            for raw in definition.get(key) or []:
                term = str(raw).strip().lower()
                if not term:
                    continue
                idx = lowered.find(term)
                if idx >= 0:
                    matches.append(RuleMatch(idx, idx + len(term), _excerpt(sample, idx, idx + len(term)), term=str(raw)))
        matches = matches[:MAX_MATCHES]
        matched = bool(matches)

    duration_ms = round((time.perf_counter() - started) * 1000, 3)
    return RuleTestResult(
        matched=matched,
        matches=matches,
        match_count=len(matches),
        score=score,
        duration_ms=duration_ms,
        truncated=truncated,
    )
