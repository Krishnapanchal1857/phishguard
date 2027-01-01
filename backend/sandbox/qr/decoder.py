"""Bounded QR image validation and decoding (standalone; no backend imports).

Pipeline (docs/06 §6 input caps):

1. Reject empty / oversize (> 5 MB) inputs and SVG (SVG is a scriptable document,
   never an image to rasterize here).
2. Validate the container with Pillow **before** any decoder sees pixels: allowlisted
   raster formats only, dimensions read from the header, ``<= 25 MP`` cap, structural
   ``verify()``. Pillow is required for validation; if it is unavailable the result is
   ``pillow_unavailable`` rather than an unvalidated decode.
3. Decode with OpenCV's ``QRCodeDetector`` when ``cv2`` + ``numpy`` are installed.
   Without them the result is an explicit ``decoder_unavailable`` -- payloads are never
   guessed or fabricated.
4. Classify each payload (``url``, ``upi``, ``wifi``, ``vcard``, ``text``, ``other``)
   and cap payload sizes. Output is a plain JSON-safe dict (see ``schemas.sandbox``).
"""

from __future__ import annotations

import importlib.util
import io
import os
import re
from typing import Any, Mapping

MAX_IMAGE_BYTES = 5 * 1024 * 1024
MAX_IMAGE_PIXELS = 25_000_000
MAX_PAYLOAD_CHARS = 4096
MAX_DECODED_PAYLOADS = 8

#: Pillow format name -> normalized format label.
ALLOWED_IMAGE_FORMATS: dict[str, str] = {
    "PNG": "png",
    "JPEG": "jpeg",
    "MPO": "jpeg",
    "GIF": "gif",
    "BMP": "bmp",
    "WEBP": "webp",
    "TIFF": "tiff",
    "ICO": "ico",
}

_SCHEME_PREFIX_RE = re.compile(r"^[a-z][a-z0-9+.\-]*:")
_DANGEROUS_SCHEMES = ("javascript:", "vbscript:", "data:", "file:", "jar:", "blob:")
_SVG_SNIFF_BYTES = 1024


def _module_available(name: str) -> bool:
    try:
        return importlib.util.find_spec(name) is not None
    except (ImportError, ValueError):
        return False


def classify_qr_payload(payload: str) -> str:
    """Classify a decoded payload into a coarse, schema-stable payload type."""
    text = (payload or "").lstrip("\ufeff").strip()
    if not text:
        return "text"
    lowered = text.lower()
    if lowered.startswith("begin:vcard"):
        return "vcard"
    if lowered.startswith("wifi:"):
        return "wifi"
    if lowered.startswith("upi://"):
        return "upi"
    if lowered.startswith(("http://", "https://")):
        return "url"
    if _SCHEME_PREFIX_RE.match(lowered):
        return "other"
    return "text"


def _base_result(pillow_available: bool, cv2_available: bool) -> dict[str, Any]:
    return {
        "valid_image": False,
        "image_format": None,
        "width": None,
        "height": None,
        "decoded": [],
        "issues": [],
        "error_code": None,
        "error_message": None,
        "pillow_available": pillow_available,
        "cv2_available": cv2_available,
        "decode_engine": None,
    }


def _add_issue(result: dict[str, Any], issue: str) -> None:
    if issue not in result["issues"]:
        result["issues"].append(issue)


def _looks_like_svg(data: bytes, filename: str | None) -> bool:
    if filename and filename.strip().lower().endswith(".svg"):
        return True
    head = data[: _SVG_SNIFF_BYTES + 3].lstrip(b"\xef\xbb\xbf \t\r\n")
    if not head.startswith(b"<"):
        return False
    lowered = head.lower()
    return b"<svg" in lowered or b"<html" in lowered or b"<!doctype svg" in lowered or b"<?xml" in lowered


def _pillow_imports():
    from PIL import Image  # type: ignore[import-not-found]

    return Image


def _opencv_imports():
    import cv2  # type: ignore[import-not-found]
    import numpy  # type: ignore[import-not-found]

    return cv2, numpy


def _decode_with_opencv(cv2: Any, numpy: Any, pil_image: Any) -> tuple[list[str], str | None]:
    """Return (payloads, error_note). Only ever returns strings produced by OpenCV."""
    try:
        gray = numpy.asarray(pil_image.convert("L"))
    except Exception as exc:  # noqa: BLE001 - malformed pixel data
        return [], f"pixel_conversion_failed:{type(exc).__name__}"
    detector = cv2.QRCodeDetector()
    payloads: list[str] = []

    def _add(text: Any) -> None:
        if isinstance(text, (bytes, bytearray)):
            try:
                text = text.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                return
        if isinstance(text, str) and text:
            payloads.append(text)

    # Multi-code path first (available since OpenCV 4.3); tolerate older signatures.
    try:
        multi = detector.detectAndDecodeMulti(gray)
        if isinstance(multi, (tuple, list)) and len(multi) >= 2:
            infos = multi[1]
            if isinstance(infos, (tuple, list)):
                for info in infos:
                    _add(info)
    except Exception:  # noqa: BLE001 - fall back to single-code decode
        pass
    if not payloads:
        try:
            text, _points, _straight = detector.detectAndDecode(gray)
            _add(text)
        except Exception as exc:  # noqa: BLE001
            if not payloads:
                return [], f"opencv_error:{type(exc).__name__}"
    return payloads, None


def decode_qr_bytes(
    data: bytes,
    filename: str | None = None,
    *,
    max_bytes: int = MAX_IMAGE_BYTES,
    max_pixels: int = MAX_IMAGE_PIXELS,
    max_payload_chars: int = MAX_PAYLOAD_CHARS,
) -> dict[str, Any]:
    """Validate and decode QR codes from image bytes.

    Never raises for bad input: every failure is reported through ``error_code`` /
    ``issues`` with ``valid_image=False`` where the container could not be validated.
    """
    pillow_available = _module_available("PIL")
    cv2_available = _module_available("cv2") and _module_available("numpy")
    result = _base_result(pillow_available, cv2_available)

    if not isinstance(data, (bytes, bytearray)):
        result["error_code"] = "invalid_input"
        result["error_message"] = "image data must be bytes"
        return result
    raw = bytes(data)
    if not raw:
        result["error_code"] = "empty_input"
        result["error_message"] = "image data is empty"
        return result
    if len(raw) > int(max_bytes):
        result["error_code"] = "image_too_large"
        result["error_message"] = f"image exceeds the {int(max_bytes)}-byte limit"
        return result
    if _looks_like_svg(raw, filename):
        result["error_code"] = "svg_not_supported"
        result["error_message"] = "SVG input is not accepted; supply a raster image"
        _add_issue(result, "svg_rejected")
        return result

    if not pillow_available:
        result["error_code"] = "pillow_unavailable"
        result["error_message"] = "Pillow is required to validate images before decoding"
        _add_issue(result, "pillow_not_installed")
        return result

    Image = _pillow_imports()
    try:
        with Image.open(io.BytesIO(raw)) as probe:
            raw_format = str(probe.format or "").upper()
            width, height = probe.size
            if raw_format not in ALLOWED_IMAGE_FORMATS:
                result["error_code"] = "unsupported_image_format"
                result["error_message"] = f"image format {raw_format or 'unknown'} is not supported"
                return result
            if width <= 0 or height <= 0:
                result["error_code"] = "invalid_image"
                result["error_message"] = "image has invalid dimensions"
                return result
            if int(width) * int(height) > int(max_pixels):
                result["error_code"] = "too_many_pixels"
                result["error_message"] = f"image exceeds the {int(max_pixels)}-pixel limit"
                return result
            # verify() walks the container structure without decoding pixel data.
            probe.verify()
    except Exception as exc:  # noqa: BLE001 - any Pillow failure means "not a valid image"
        name = type(exc).__name__
        if name == "DecompressionBombError":
            result["error_code"] = "too_many_pixels"
            result["error_message"] = "image exceeds the pixel limit"
        else:
            result["error_code"] = "invalid_image"
            result["error_message"] = f"image could not be parsed as a valid raster image ({name})"
        return result

    result["valid_image"] = True
    result["image_format"] = ALLOWED_IMAGE_FORMATS[raw_format]
    result["width"] = int(width)
    result["height"] = int(height)

    if not cv2_available:
        result["error_code"] = "decoder_unavailable"
        result["error_message"] = "QR decoding engine (OpenCV + numpy) is not installed"
        _add_issue(result, "opencv_not_installed")
        return result

    try:
        cv2, numpy = _opencv_imports()
    except Exception:  # noqa: BLE001 - partially broken install
        result["error_code"] = "decoder_unavailable"
        result["error_message"] = "QR decoding engine (OpenCV + numpy) is not installed"
        _add_issue(result, "opencv_not_installed")
        return result

    try:
        with Image.open(io.BytesIO(raw)) as image:
            # Only the first frame of an animated image is inspected; cap frames.
            image.seek(0)
            frame = image.copy()
    except Exception as exc:  # noqa: BLE001
        result["valid_image"] = False
        result["error_code"] = "invalid_image"
        result["error_message"] = f"image could not be decoded ({type(exc).__name__})"
        return result

    payloads, note = _decode_with_opencv(cv2, numpy, frame)
    result["decode_engine"] = "opencv"
    if note is not None:
        result["error_code"] = "decode_failed"
        result["error_message"] = "OpenCV failed while decoding the image"
        _add_issue(result, note)

    seen: set[str] = set()
    decoded: list[dict[str, Any]] = []
    for payload in payloads:
        if payload in seen:
            continue
        seen.add(payload)
        if len(payload) > int(max_payload_chars):
            payload = payload[: int(max_payload_chars)]
            _add_issue(result, "payload_truncated")
        payload_type = classify_qr_payload(payload)
        if payload.strip().lower().startswith(_DANGEROUS_SCHEMES):
            _add_issue(result, "dangerous_payload_scheme")
        decoded.append({"payload": payload, "payload_type": payload_type, "length": len(payload)})
        if len(decoded) >= MAX_DECODED_PAYLOADS:
            _add_issue(result, "additional_payloads_ignored")
            break
    result["decoded"] = decoded
    if not decoded and result["error_code"] is None:
        _add_issue(result, "no_qr_detected")
    return result


class QrDecoder:
    """Service object holding byte/pixel caps (injectable for tests and workers)."""

    def __init__(
        self,
        *,
        max_bytes: int = MAX_IMAGE_BYTES,
        max_pixels: int = MAX_IMAGE_PIXELS,
        max_payload_chars: int = MAX_PAYLOAD_CHARS,
    ) -> None:
        self.max_bytes = max(1, int(max_bytes))
        self.max_pixels = max(1, int(max_pixels))
        self.max_payload_chars = max(16, int(max_payload_chars))

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> "QrDecoder":
        source = os.environ if env is None else env

        def _int(name: str, default: int, lo: int, hi: int) -> int:
            try:
                value = int(float(str(source.get(name, default)).strip() or default))
            except (TypeError, ValueError):
                value = default
            return max(lo, min(hi, value))

        return cls(
            max_bytes=_int("SANDBOX_QR_MAX_IMAGE_BYTES", MAX_IMAGE_BYTES, 1024, MAX_IMAGE_BYTES),
            max_pixels=_int("SANDBOX_QR_MAX_PIXELS", MAX_IMAGE_PIXELS, 100, MAX_IMAGE_PIXELS),
        )

    def decode(self, data: bytes, filename: str | None = None) -> dict[str, Any]:
        return decode_qr_bytes(
            data,
            filename,
            max_bytes=self.max_bytes,
            max_pixels=self.max_pixels,
            max_payload_chars=self.max_payload_chars,
        )


__all__ = [
    "ALLOWED_IMAGE_FORMATS",
    "MAX_DECODED_PAYLOADS",
    "MAX_IMAGE_BYTES",
    "MAX_IMAGE_PIXELS",
    "MAX_PAYLOAD_CHARS",
    "QrDecoder",
    "classify_qr_payload",
    "decode_qr_bytes",
]
