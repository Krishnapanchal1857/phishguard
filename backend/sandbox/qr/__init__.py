"""Bounded QR image validation/decoding. The FastAPI app lives in ``.app``."""

from .decoder import (
    ALLOWED_IMAGE_FORMATS,
    MAX_IMAGE_BYTES,
    MAX_IMAGE_PIXELS,
    MAX_PAYLOAD_CHARS,
    QrDecoder,
    classify_qr_payload,
    decode_qr_bytes,
)

__all__ = [
    "ALLOWED_IMAGE_FORMATS",
    "MAX_IMAGE_BYTES",
    "MAX_IMAGE_PIXELS",
    "MAX_PAYLOAD_CHARS",
    "QrDecoder",
    "classify_qr_payload",
    "decode_qr_bytes",
]
