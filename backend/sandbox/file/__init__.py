"""Bounded static file inspector (stdlib only). The FastAPI app lives in ``.app``."""

from .inspector import (
    DEFAULT_MAX_BYTES,
    DEFAULT_MAX_ENTRIES,
    DEFAULT_MAX_RATIO,
    DEFAULT_MAX_UNCOMPRESSED,
    FileInspector,
    FileTooLargeError,
    inspect_bytes,
    sniff_type,
)

__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_RATIO",
    "DEFAULT_MAX_UNCOMPRESSED",
    "FileInspector",
    "FileTooLargeError",
    "inspect_bytes",
    "sniff_type",
]
