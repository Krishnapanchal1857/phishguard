"""UPI deep-link parsing and heuristic payment-pattern checks (shared by message/QR)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any
from urllib.parse import parse_qsl, unquote, urlsplit

from detection import constants as C
from detection.normalization import bounded_excerpt, normalize_unicode

_VPA_RE = re.compile(r"^[a-zA-Z0-9._-]{2,256}@[a-zA-Z][a-zA-Z0-9.\-]{1,64}$")
_URL_IN_NOTE_RE = re.compile(r"(?i)(?:https?://|hxxps?://|www\.|\[\.\])|\.(?:com|net|org|xyz|top|link|in|co)\b")
_SCAM_NOTE_TERMS = (
    "lottery", "prize", "winner", "jackpot", "kyc", "refund", "cashback", "reward", "gift",
    "urgent", "immediately", "verify", "support", "helpdesk", "loan", "fee", "deposit",
    "collect", "request", "claim", "bonus", "lucky", "invest", "profit", "job", "salary",
    "लॉटरी", "इनाम", "बक्षीस", "केवाईसी", "केवायसी", "रिफंड", "तुरंत", "जल्दी", "तात्काळ",
    "लवकर", "लोन", "ऋण", "कर्ज", "नौकरी", "नोकरी", "भुगतान", "पैसे", "इनाम", "पुरस्कार",
)
_BRAND_TOKENS_IN_HANDLE = (
    "paytm", "phonepe", "phone", "gpay", "googlepay", "google", "bhim", "sbi", "hdfc", "icici",
    "axis", "kotak", "amazon", "flipkart", "airtel", "jio", "yono", "bank", "upi", "bob", "pnb",
)
_HANDLE_BRAND_ALIGNMENT: dict[str, frozenset[str]] = {
    "paytm": frozenset({"paytm"}),
    "ybl": frozenset({"phonepe", "phone"}),
    "ibl": frozenset({"phonepe", "phone"}),
    "okaxis": frozenset({"google", "gpay", "googlepay"}),
    "okhdfcbank": frozenset({"google", "gpay", "googlepay"}),
    "okicici": frozenset({"google", "gpay", "googlepay"}),
    "oksbi": frozenset({"google", "gpay", "googlepay"}),
}
_DEFAULT_ALIGNMENT: dict[str, frozenset[str]] = {
    "sbi": frozenset({"sbi"}),
    "hdfcbank": frozenset({"hdfc"}),
    "icici": frozenset({"icici"}),
    "axisbank": frozenset({"axis"}),
    "kotak": frozenset({"kotak"}),
    "barodafcu": frozenset({"bob"}),
    "pnb": frozenset({"pnb"}),
}


@dataclass(frozen=True)
class UpiPayment:
    raw_excerpt: str
    payee_address: str | None
    payee_name: str | None
    amount: str | None
    currency: str | None
    note: str | None
    transaction_ref: str | None
    merchant_code: str | None
    mode: str | None
    malformed: bool
    error: str | None


def parse_upi_uri(payload: str) -> UpiPayment | None:
    """Parse a ``upi://pay?...`` URI. Returns None when the payload is not a UPI URI."""
    if not isinstance(payload, str):
        return None
    text = normalize_unicode(payload).strip()
    low = text.lower()
    if not (low.startswith("upi://") or low.startswith("upi:pay") or low.startswith("upi://pay")):
        return None
    raw_excerpt = bounded_excerpt(text, 200)
    try:
        split = urlsplit(text)
        # urlsplit("upi://pay?pa=...") -> netloc="pay", query="pa=..."
        params = parse_qsl(split.query, keep_blank_values=True, max_num_fields=50)
        if not params and "?" in text:
            # tolerate upper-case scheme or odd separators
            params = parse_qsl(text.split("?", 1)[1], keep_blank_values=True, max_num_fields=50)
    except ValueError as exc:
        return UpiPayment(raw_excerpt, None, None, None, None, None, None, None, None, True, f"UPI URI could not be parsed: {exc}")

    data: dict[str, str] = {}
    for key, value in params:
        k = key.strip().lower()
        if k not in data:
            data[k] = value.strip()

    def _clean(value: str | None, limit: int = 256) -> str | None:
        if value is None:
            return None
        cleaned = unquote(value)
        cleaned = re.sub(r"[\x00-\x1f\x7f]", " ", cleaned)
        cleaned = re.sub(r"\s+", " ", cleaned).strip()
        if not cleaned:
            return None
        return cleaned[:limit]

    pa = _clean(data.get("pa"), 256)
    pn = _clean(data.get("pn"), 120)
    am = _clean(data.get("am"), 32)
    cu = _clean(data.get("cu"), 12)
    tn = _clean(data.get("tn"), 200)
    tr = _clean(data.get("tr"), 64)
    mc = _clean(data.get("mc"), 32)
    mode = _clean(data.get("mode"), 8)
    malformed = not pa
    error = None if pa else "UPI URI is missing the payee address (pa) parameter"
    return UpiPayment(
        raw_excerpt=raw_excerpt,
        payee_address=pa,
        payee_name=pn,
        amount=am,
        currency=cu,
        note=tn,
        transaction_ref=tr,
        merchant_code=mc,
        mode=mode,
        malformed=malformed,
        error=error,
    )


def vpa_handle_suffix(vpa: str | None) -> str | None:
    if not vpa or "@" not in vpa:
        return None
    return vpa.rsplit("@", 1)[-1].lower()


def is_valid_vpa_format(vpa: str | None) -> bool:
    return bool(vpa and _VPA_RE.match(vpa))


def assess_upi_payment(payment: UpiPayment) -> dict[str, Any]:
    """Run heuristic checks on a parsed UPI payment. Never contacts a PSP or bank."""
    suspicious: list[dict[str, Any]] = []

    def flag(check: str, title: str, severity: float, reliability: float, detail: str) -> None:
        suspicious.append(
            {
                "check": check,
                "title": title,
                "severity": float(severity),
                "reliability": float(reliability),
                "detail": detail[:400],
            }
        )

    pa = payment.payee_address
    pn = payment.payee_name
    suffix = vpa_handle_suffix(pa)
    local_part = pa.rsplit("@", 1)[0].lower() if pa and "@" in pa else ""

    if payment.malformed or not pa:
        flag("missing_payee", "UPI request has no payee address", 0.55, 0.90, payment.error or "Missing payee address (pa).")
    else:
        if not is_valid_vpa_format(pa):
            flag("invalid_payee_handle", "UPI payee address has an invalid format", 0.45, 0.85, f"Payee address '{bounded_excerpt(pa, 80)}' does not match a valid VPA format.")
        if suffix and suffix not in C.UPI_HANDLE_SUFFIXES:
            flag("unknown_payee_handle_suffix", "UPI payee handle suffix is not a commonly recognised PSP handle", 0.32, 0.62, f"Handle '@{bounded_excerpt(suffix, 40)}' is not in the local PSP suffix list; the payee's bank/PSP could not be identified.")
        if suffix and not pn:
            flag("missing_payee_name", "UPI request has no payee name", 0.20, 0.70, "The 'pn' payee-name parameter is missing, so the recipient cannot be shown to the user.")

        # Brand imitation in the VPA local part vs handle suffix.
        if local_part and suffix:
            tokens = [tok for tok in re.split(r"[^a-z]+", local_part) if tok]
            brands = sorted({tok for tok in _BRAND_TOKENS_IN_HANDLE if tok in tokens or (len(tok) >= 5 and tok in local_part)})
            aligned_set = _HANDLE_BRAND_ALIGNMENT.get(suffix) or _DEFAULT_ALIGNMENT.get(suffix) or frozenset()
            misaligned = [b for b in brands if b not in aligned_set and not (suffix == b)]
            if misaligned:
                flag(
                    "brand_imitation_in_payee_handle",
                    "UPI payee handle uses a brand name with an unrelated PSP handle",
                    0.55,
                    0.72,
                    f"The payee handle '{bounded_excerpt(pa, 80)}' contains brand-like text ({', '.join(misaligned)}) that does not match the handle suffix '@{suffix}'. Verify the payee in your own UPI app before paying.",
                )

    # Amount patterns.
    amount_value: Decimal | None = None
    if payment.amount is not None:
        try:
            amount_value = Decimal(payment.amount.replace(",", ""))
            if not amount_value.is_finite() or amount_value < 0:
                raise InvalidOperation
        except (InvalidOperation, ValueError):
            amount_value = None
            flag("invalid_amount", "UPI amount is not a valid number", 0.35, 0.85, f"Amount value '{bounded_excerpt(payment.amount, 32)}' could not be parsed.")
        if amount_value is not None:
            if amount_value >= Decimal("100000"):
                flag("high_amount", "UPI request asks for a very high amount", 0.35, 0.62, f"Requested amount is {amount_value} {payment.currency or 'INR'}; verify the payee independently.")
            elif amount_value >= Decimal("10000"):
                flag("elevated_amount", "UPI request asks for a large amount", 0.25, 0.60, f"Requested amount is {amount_value} {payment.currency or 'INR'}; confirm the payee before paying.")
    if payment.currency and payment.currency.upper() != "INR":
        flag("non_inr_currency", "UPI request uses a non-INR currency code", 0.25, 0.70, f"Currency parameter '{bounded_excerpt(payment.currency, 12)}' is not INR.")

    # Suspicious payee name / note text.
    text_fields = [field for field in (pn, payment.note) if field]
    joined = " ".join(text_fields).lower()
    if joined:
        matched = [term for term in C.UPI_BRAND_TOKENS if term in joined]
        # brand-like text in a payee name/note is only weakly suspicious; scam/urgency terms are stronger
        scam = [term for term in _SCAM_NOTE_TERMS if term in joined]
        if scam:
            flag(
                "suspicious_payee_text",
                "UPI payee name or transaction note contains scam/urgency language",
                0.48,
                0.72,
                f"Payee/note text contains: {', '.join(scam[:8])}. Legitimate payment requests rarely use lottery, KYC, refund or urgency wording.",
            )
        elif matched:
            flag(
                "brand_reference_in_payment_text",
                "UPI payee name or note references a brand or payment service",
                0.28,
                0.60,
                f"Payee/note text mentions: {', '.join(matched[:8])}. Verify that the payee is the real organisation before paying.",
            )
        note_text = " ".join(part for part in (pn, payment.note) if part)
        if _URL_IN_NOTE_RE.search(note_text):
            flag("url_in_payment_note", "UPI payee name or note contains a web address", 0.45, 0.75, "A payment note containing a link is unusual and may direct the payer to a phishing page.")
        if amount_value is not None and amount_value <= Decimal("10") and scam:
            flag(
                "small_amount_lure",
                "UPI request combines a tiny amount with prize/refund/KYC wording",
                0.50,
                0.72,
                "Small 'test' or 'verification' payment requests paired with prize, refund or KYC wording are a common UPI scam pattern.",
            )
    if payment.note and not re.search(r"[a-zA-Z\u0900-\u097f]", payment.note):
        pass

    suspicious.sort(key=lambda item: (-(item["severity"] * item["reliability"]), item["check"]))
    max_severity = max((item["severity"] for item in suspicious), default=0.0)
    max_reliability = max((item["reliability"] for item in suspicious if item["severity"] == max_severity), default=0.0)
    return {
        "payee_address": pa,
        "payee_name_excerpt": bounded_excerpt(pn, 80) if pn else None,
        "amount": payment.amount[:32] if payment.amount else None,
        "currency": payment.currency[:12] if payment.currency else None,
        "note_excerpt": bounded_excerpt(payment.note, 120) if payment.note else None,
        "transaction_ref_present": bool(payment.transaction_ref),
        "merchant_code": payment.merchant_code[:32] if payment.merchant_code else None,
        "mode": payment.mode[:8] if payment.mode else None,
        "malformed": payment.malformed,
        "suspicious_checks": suspicious,
        "suspicious_count": len(suspicious),
        "max_severity": float(max_severity),
        "max_reliability": float(max_reliability),
        "assessment": "suspicious_patterns" if suspicious else "no_overt_red_flags",
        "note": "UPI details are attacker-supplied text; no bank or PSP was contacted. Route official payment apps only.",
    }


__all__ = ["UpiPayment", "assess_upi_payment", "is_valid_vpa_format", "parse_upi_uri", "vpa_handle_suffix"]
