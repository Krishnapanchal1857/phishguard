"""Bounded static file inspection (stdlib only; never executes or extracts files).

Returns hash / magic / archive summary / macro indicators. Everything happens in
memory with ``io.BytesIO``: no entry is written to disk, no macro/JS/PDF action is
executed, and archive entries are only opened for tiny ``.rels`` relationship files
to detect external relationships. Container bombs, encrypted archives and
unparsed containers are reported as explicit coverage gaps, never as "clean".
"""

from __future__ import annotations

import hashlib
import io
import re
import struct
import tarfile
import zipfile
from typing import Any, BinaryIO

DEFAULT_MAX_BYTES = 25 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 1000
DEFAULT_MAX_UNCOMPRESSED = 250 * 1024 * 1024
DEFAULT_MAX_RATIO = 100.0
MAX_RELS_BYTES = 256 * 1024
_MAX_ARCHIVE_DEPTH = 3  # nested archives are listed/summarized only by signature, never unpacked

_MAGIC_HEX_BYTES = 16
_SUSPICIOUS_PATH_RE = re.compile(r"(^/|^[A-Za-z]:[\\/]|(^|[\\/])\.\.([\\/]|$)|\\x00)")
_DOUBLE_EXT_RE = re.compile(
    r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv|html?|rtf)\.(?:exe|scr|com|pif|js|jse|vbs|vbe|bat|cmd|ps1|jar|zip|rar|lnk|hta|iso)$",
    re.IGNORECASE,
)

EXTENSION_TYPES: dict[str, set[str]] = {
    ".pdf": {"pdf"},
    ".zip": {"zip"},
    ".docx": {"docx"},
    ".docm": {"docx"},
    ".dotx": {"docx"},
    ".dotm": {"docx"},
    ".xlsx": {"xlsx"},
    ".xlsm": {"xlsx"},
    ".xltx": {"xlsx"},
    ".xltm": {"xlsx"},
    ".pptx": {"pptx"},
    ".pptm": {"pptx"},
    ".potx": {"pptx"},
    ".ppsx": {"pptx"},
    ".jar": {"jar"},
    ".war": {"jar"},
    ".ear": {"jar"},
    ".apk": {"apk"},
    ".odt": {"odt"},
    ".ods": {"ods"},
    ".odp": {"odp"},
    ".doc": {"ole_doc"},
    ".dot": {"ole_doc"},
    ".xls": {"ole_xls"},
    ".xlt": {"ole_xls"},
    ".ppt": {"ole_ppt"},
    ".pps": {"ole_ppt"},
    ".msg": {"ole_msg"},
    ".rtf": {"rtf"},
    ".exe": {"pe"},
    ".dll": {"pe"},
    ".sys": {"pe"},
    ".scr": {"pe"},
    ".elf": {"elf"},
    ".bin": {"elf", "macho", "pe", "octet-stream"},
    ".png": {"png"},
    ".jpg": {"jpeg"},
    ".jpeg": {"jpeg"},
    ".gif": {"gif"},
    ".webp": {"webp"},
    ".gz": {"gzip"},
    ".tgz": {"gzip"},
    ".7z": {"7z"},
    ".rar": {"rar"},
    ".bz2": {"bzip2"},
    ".xz": {"xz"},
    ".tar": {"tar"},
    ".html": {"html"},
    ".htm": {"html"},
    ".xml": {"xml"},
    ".txt": {"text"},
    ".csv": {"text"},
    ".log": {"text"},
    ".md": {"text"},
    ".eml": {"email"},
}

_MIME_BY_TYPE: dict[str, str] = {
    "pdf": "application/pdf",
    "zip": "application/zip",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "jar": "application/java-archive",
    "apk": "application/vnd.android.package-archive",
    "odt": "application/vnd.oasis.opendocument.text",
    "ods": "application/vnd.oasis.opendocument.spreadsheet",
    "odp": "application/vnd.oasis.opendocument.presentation",
    "ole_doc": "application/msword",
    "ole_xls": "application/vnd.ms-excel",
    "ole_ppt": "application/vnd.ms-powerpoint",
    "ole_msg": "application/vnd.ms-outlook",
    "ole": "application/x-ole-storage",
    "rtf": "application/rtf",
    "pe": "application/vnd.microsoft.portable-executable",
    "elf": "application/x-executable",
    "macho": "application/x-mach-binary",
    "png": "image/png",
    "jpeg": "image/jpeg",
    "gif": "image/gif",
    "webp": "image/webp",
    "gzip": "application/gzip",
    "7z": "application/x-7z-compressed",
    "rar": "application/vnd.rar",
    "bzip2": "application/x-bzip2",
    "xz": "application/x-xz",
    "tar": "application/x-tar",
    "html": "text/html",
    "xml": "application/xml",
    "text": "text/plain",
    "email": "message/rfc822",
    "octet-stream": "application/octet-stream",
    "empty": "application/x-empty",
}

_EXECUTABLE_TYPES = frozenset({"pe", "elf", "macho"})


class FileTooLargeError(ValueError):
    """Raised when the input exceeds the configured inspection size limit."""

    code = "file_too_large"


def _printable_ratio(data: bytes) -> float:
    sample = data[:4096]
    if not sample:
        return 0.0
    printable = sum(1 for b in sample if 32 <= b <= 126 or b in (9, 10, 13))
    return printable / len(sample)


def sniff_type(data: bytes) -> str:
    """Magic-byte type detection. Returns a coarse detected type key."""
    if not data:
        return "empty"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")):
        return "zip"
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if data.startswith(b"{\\rtf"):
        return "rtf"
    if data.startswith(b"MZ"):
        return "pe"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if data.startswith(b"Rar!\x1a\x07"):
        return "rar"
    if data.startswith(b"BZh"):
        return "bzip2"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if len(data) > 262 and data[257:262] == b"ustar":
        return "tar"
    head = data[:512].lstrip().lower()
    if head.startswith((b"<!doctype html", b"<html", b"<head", b"<body", b"<script", b"<iframe")):
        return "html"
    if head.startswith(b"<?xml"):
        return "xml"
    if data.startswith((b"From ", b"Return-Path:", b"Received:", b"Delivered-To:", b"Date:", b"Message-ID:", b"MIME-Version:")):
        return "email"
    if b"\x00" not in data[:4096] and _printable_ratio(data) >= 0.95:
        return "text"
    try:
        data[:4096].decode("utf-8")
        if b"\x00" not in data[:4096] and _printable_ratio(data) >= 0.85:
            return "text"
    except UnicodeDecodeError:
        pass
    return "octet-stream"


def _clean_name(value: str, limit: int = 200) -> str:
    text = "".join(ch for ch in str(value) if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    return text[: limit - 1] + "…" if len(text) > limit else text


def _base_extension(filename: str | None) -> tuple[str | None, str | None]:
    if not filename:
        return None, None
    # Never use the supplied name as a path; keep only the final component.
    cleaned = _clean_name(filename.replace("\\", "/").rsplit("/", 1)[-1], 255)
    if not cleaned:
        return None, None
    dot = cleaned.rfind(".")
    ext = cleaned[dot:].lower() if dot > 0 else None
    return cleaned, ext


def _empty_archive(fmt: str) -> dict[str, Any]:
    return {
        "format": fmt,
        "entries": 0,
        "total_uncompressed_bytes": 0,
        "largest_entry_bytes": 0,
        "max_compression_ratio": 0.0,
        "encrypted": False,
        "truncated": False,
        "suspicious_paths": [],
        "sample_entries": [],
    }


def _inspect_zip(data: bytes, limits: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None, list[str], list[str], int, bool]:
    """Inspect ZIP metadata in memory. Returns (archive, document, macro_flags, gaps, embedded, unanalyzable)."""
    max_entries = int(limits["max_archive_entries"])
    max_total = int(limits["max_total_uncompressed"])
    max_ratio_allowed = float(limits["max_compression_ratio"])
    archive = _empty_archive("zip")
    gaps: list[str] = []
    macro_flags: list[str] = []
    doc_flags: list[str] = []
    features: dict[str, Any] = {}
    embedded = 0
    unanalyzable = False
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, OSError, ValueError, EOFError, struct.error):
        gaps.append("archive_parse_failed")
        archive["truncated"] = True
        return archive, None, macro_flags, gaps, embedded, True

    with zf:
        infos: list[zipfile.ZipInfo] = []
        truncated = False
        try:
            for index, info in enumerate(zf.infolist()):
                if index >= max_entries:
                    truncated = True
                    break
                infos.append(info)
        except Exception:  # noqa: BLE001 - malformed central directory
            gaps.append("archive_parse_failed")
            truncated = True
        names = [info.filename for info in infos]
        names_lower = [name.lower() for name in names]
        total = sum(max(0, int(info.file_size)) for info in infos)
        largest = max((max(0, int(info.file_size)) for info in infos), default=0)
        ratios: list[float] = []
        for info in infos:
            size = max(0, int(info.file_size))
            compressed = max(0, int(info.compress_size))
            if compressed == 0:
                ratios.append(float(size) if size > 0 else 1.0)
            else:
                ratios.append(size / compressed)
        max_ratio = max(ratios, default=0.0)
        encrypted = any(bool(info.flag_bits & 0x1) for info in infos)
        suspicious = []
        for name in names:
            if _SUSPICIOUS_PATH_RE.search(name) or "\x00" in name:
                suspicious.append(_clean_name(name))
            if len(suspicious) >= 20:
                break
        archive.update(
            {
                "entries": len(infos),
                "total_uncompressed_bytes": total,
                "largest_entry_bytes": largest,
                "max_compression_ratio": round(min(max_ratio, 999_999.0), 2),
                "encrypted": encrypted,
                "truncated": truncated,
                "suspicious_paths": suspicious,
                "sample_entries": [_clean_name(name) for name in names[:20]],
            }
        )

        subtype = "zip"
        if any(name == "AndroidManifest.xml" for name in names) and any(name.startswith("classes") and name.endswith(".dex") for name in names):
            subtype = "apk"
        elif any(name == "word/document.xml" or name.startswith("word/") for name in names_lower):
            subtype = "docx"
        elif any(name == "xl/workbook.xml" or name.startswith("xl/") for name in names_lower):
            subtype = "xlsx"
        elif any(name == "ppt/presentation.xml" or name.startswith("ppt/") for name in names_lower):
            subtype = "pptx"
        elif "mimetype" in names and any(name.startswith("META-INF/") for name in names):
            try:
                raw_mime = zf.read("mimetype")[:200].decode("ascii", "ignore")
            except Exception:  # noqa: BLE001
                raw_mime = ""
            if "opendocument.text" in raw_mime:
                subtype = "odt"
            elif "opendocument.spreadsheet" in raw_mime:
                subtype = "ods"
            elif "opendocument.presentation" in raw_mime:
                subtype = "odp"
        elif any(name.startswith("META-INF/") for name in names) and any(name.endswith(".class") for name in names):
            subtype = "jar"
        archive["format"] = subtype if subtype in ("docx", "xlsx", "pptx", "odt", "ods", "odp", "apk", "jar") else "zip"
        features["subtype"] = subtype

        # Macro / active-content indicators from the central directory (no extraction).
        vba_entries = [name for name in names if name.lower().endswith("vbaproject.bin") or name.lower().endswith("vbadata.xml")]
        if vba_entries:
            macro_flags.append("vba_project_in_archive")
            doc_flags.append("vba_project_present")
        if any("activex/" in name for name in names_lower):
            doc_flags.append("activex_control")
        embedded = sum(1 for name in names_lower if "embeddings/" in name or name.startswith("embeddings/"))
        if any(name.lower().startswith(("customui/", "_xmlsignatures/")) or "/customui/" in name.lower() for name in names_lower):
            doc_flags.append("custom_ui_or_signature_parts")

        # Only tiny .rels files are opened in memory; everything else stays unopened.
        external_rels = 0
        if not encrypted:
            for info in infos:
                if not info.filename.lower().endswith(".rels"):
                    continue
                if info.file_size > MAX_RELS_BYTES or info.flag_bits & 0x1:
                    continue
                try:
                    with zf.open(info, "r") as handle:
                        rel_payload = handle.read(MAX_RELS_BYTES + 1)
                except Exception:  # noqa: BLE001
                    gaps.append("relationships_part_unreadable")
                    continue
                if len(rel_payload) > MAX_RELS_BYTES:
                    gaps.append("relationships_part_truncated")
                    continue
                lowered = rel_payload.lower()
                if b'targetmode="external"' in lowered or b"targetmode='external'" in lowered:
                    external_rels += 1
            if external_rels:
                doc_flags.append("external_relationships")
        features["external_relationship_parts"] = external_rels
        features["vba_entries"] = [_clean_name(v) for v in vba_entries[:10]]
        features["activex_present"] = "activex_control" in doc_flags

        if total > max_total or max_ratio > max_ratio_allowed or truncated:
            gaps.append("archive_limits_exceeded_not_fully_inspected")
            unanalyzable = True
        if encrypted:
            gaps.append("encrypted_archive_not_analyzable")
            unanalyzable = True
        if subtype in ("docx", "xlsx", "pptx") and not vba_entries:
            # Absence of vbaProject.bin is a positive structural observation for OOXML.
            features["ooxml_macro_part_absent"] = True

    document: dict[str, Any] | None = None
    if subtype in ("docx", "xlsx", "pptx", "odt", "ods", "odp"):
        document = {
            "kind": subtype,
            "encrypted": bool(archive["encrypted"]),
            "macro_flags": list(macro_flags),
            "flags": doc_flags,
            "features": features,
        }
    elif doc_flags or macro_flags:
        document = {
            "kind": subtype,
            "encrypted": bool(archive["encrypted"]),
            "macro_flags": list(macro_flags),
            "flags": doc_flags,
            "features": features,
        }
    return archive, document, macro_flags, gaps, embedded, unanalyzable


def _inspect_pdf(data: bytes) -> tuple[dict[str, Any], list[str], list[str], int, bool]:
    version_match = re.search(rb"%PDF-(\d\.\d)", data[:32])
    version = version_match.group(1).decode("ascii") if version_match else None

    def count(pattern: bytes) -> int:
        return len(re.findall(pattern, data))

    markers = {
        "pdf_javascript": count(rb"/JavaScript\b") + count(rb"/JS\b"),
        "pdf_open_action": count(rb"/OpenAction\b"),
        "pdf_additional_actions": count(rb"/AA\b"),
        "pdf_launch_action": count(rb"/Launch\b"),
        "pdf_embedded_file": count(rb"/EmbeddedFile\b"),
        "pdf_external_uri": count(rb"/URI\b"),
        "pdf_submit_form": count(rb"/SubmitForm\b"),
        "pdf_import_data": count(rb"/ImportData\b"),
        "pdf_rich_media": count(rb"/RichMedia\b"),
        "pdf_xfa_form": count(rb"/XFA\b"),
        "pdf_acroform": count(rb"/AcroForm\b"),
        "pdf_object_streams": count(rb"/ObjStm\b"),
        "pdf_encrypted": count(rb"/Encrypt\b"),
    }
    flags = [name for name, hits in markers.items() if hits > 0]
    encrypted = markers["pdf_encrypted"] > 0
    features: dict[str, Any] = {
        "pdf_version": version,
        "marker_counts": {name: hits for name, hits in markers.items() if hits > 0},
        "estimated_page_objects": count(rb"/Type\s*/Page\b"),
        "heuristic_token_scan": True,
    }
    gaps: list[str] = []
    if encrypted:
        gaps.append("encrypted_pdf_not_fully_parsed")
    if markers["pdf_object_streams"] > 0:
        gaps.append("pdf_object_streams_not_fully_parsed")
    if markers["pdf_javascript"] > 0 or markers["pdf_launch_action"] > 0:
        gaps.append("pdf_actions_not_executed")
    document = {
        "kind": "pdf",
        "encrypted": encrypted,
        "macro_flags": [],
        "flags": flags,
        "features": features,
    }
    return document, flags, gaps, markers["pdf_embedded_file"], encrypted


def _find_marker(data: bytes, name: str) -> bool:
    ascii_hit = name.encode("ascii", "ignore") in data
    utf16_hit = name.encode("utf-16-le") in data
    return ascii_hit or utf16_hit


def _inspect_ole(data: bytes, extension: str | None) -> tuple[dict[str, Any], list[str], list[str], int, list[str]]:
    kind = "ole"
    if extension in (".doc", ".dot"):
        kind = "ole_doc"
    elif extension in (".xls", ".xlt"):
        kind = "ole_xls"
    elif extension in (".ppt", ".pps"):
        kind = "ole_ppt"
    elif extension == ".msg":
        kind = "ole_msg"

    project_markers = [m for m in ("VBA", "_VBA_PROJECT", "Macros", "Module1") if _find_marker(data, m)]
    auto_markers = [
        m
        for m in ("AutoOpen", "Auto_Open", "AutoExec", "Document_Open", "Workbook_Open", "AutoClose", "DocumentBeforeClose")
        if _find_marker(data, m)
    ]
    embedded_markers = [m for m in ("Ole10Native", "Package", "MBD") if _find_marker(data, m)]
    macro_flags: list[str] = []
    flags: list[str] = []
    if project_markers:
        macro_flags.append("ole_vba_markers_heuristic")
        flags.append("ole_vba_marker_names_detected")
    if auto_markers:
        flags.append("ole_auto_exec_marker_names_detected")
    if embedded_markers:
        flags.append("ole_embedded_object_markers")
    features = {
        "heuristic_utf16_ascii_marker_scan": True,
        "project_markers": project_markers,
        "auto_exec_markers": auto_markers[:8],
        "embedded_object_markers": embedded_markers,
        "streams_not_fully_parsed": True,
    }
    gaps = ["ole_streams_not_fully_parsed_heuristic_only"]
    document = {
        "kind": kind,
        "encrypted": False,
        "macro_flags": list(macro_flags),
        "flags": flags,
        "features": features,
    }
    embedded = 1 if embedded_markers else 0
    return document, flags, gaps, embedded


def _inspect_rtf(data: bytes) -> tuple[dict[str, Any], list[str], list[str], int]:
    lowered = data.lower()
    flags: list[str] = []
    embedded = lowered.count(b"\\objdata")
    if b"\\objdata" in lowered or b"\\objclass" in lowered:
        flags.append("rtf_embedded_object")
    if b"\\objupdate" in lowered:
        flags.append("rtf_object_auto_update")
    if b"\\objautlink" in lowered or b"\\objlink" in lowered:
        flags.append("rtf_linked_object")
    features = {
        "object_data_count": embedded,
        "objupdate_count": lowered.count(b"\\objupdate"),
        "objclass_count": lowered.count(b"\\objclass"),
    }
    gaps: list[str] = []
    if embedded:
        gaps.append("rtf_embedded_objects_not_extracted")
    document = {
        "kind": "rtf",
        "encrypted": False,
        "macro_flags": [],
        "flags": flags,
        "features": features,
    }
    return document, flags, gaps, embedded


def _inspect_tar(data: bytes, limits: dict[str, Any]) -> tuple[dict[str, Any], list[str], bool]:
    archive = _empty_archive("tar")
    gaps: list[str] = []
    unanalyzable = False
    max_entries = int(limits["max_archive_entries"])
    max_total = int(limits["max_total_uncompressed"])
    max_ratio_allowed = float(limits["max_compression_ratio"])
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            total = 0
            largest = 0
            count = 0
            suspicious: list[str] = []
            samples: list[str] = []
            truncated = False
            for member in tf:
                if count >= max_entries:
                    truncated = True
                    break
                count += 1
                size = max(0, int(member.size))
                total += size
                largest = max(largest, size)
                if len(samples) < 20:
                    samples.append(_clean_name(member.name))
                if (_SUSPICIOUS_PATH_RE.search(member.name) or member.issym() or member.islnk()) and len(suspicious) < 20:
                    suspicious.append(_clean_name(member.name))
                if total > max_total:
                    truncated = True
                    break
            archive.update(
                {
                    "entries": count,
                    "total_uncompressed_bytes": total,
                    "largest_entry_bytes": largest,
                    "max_compression_ratio": round(min(total / max(1, len(data)), 999_999.0), 2),
                    "encrypted": False,
                    "truncated": truncated,
                    "suspicious_paths": suspicious,
                    "sample_entries": samples,
                }
            )
            if total > max_total or len(data) > 0 and (total / max(1, len(data))) > max_ratio_allowed:
                gaps.append("archive_limits_exceeded_not_fully_inspected")
                unanalyzable = True
            if truncated:
                gaps.append("archive_limits_exceeded_not_fully_inspected")
                unanalyzable = True
    except (tarfile.TarError, OSError, ValueError, EOFError):
        gaps.append("archive_parse_failed")
        archive["truncated"] = True
        unanalyzable = True
    return archive, gaps, unanalyzable


def _inspect_gzip(data: bytes) -> tuple[dict[str, Any], list[str]]:
    archive = _empty_archive("gzip")
    gaps: list[str] = []
    if len(data) >= 10:
        flags = data[3]
        original_name = ""
        if flags & 0x08:  # FNAME
            offset = 10
            if flags & 0x04:  # FEXTRA
                if offset + 2 <= len(data):
                    offset += 2 + struct.unpack("<H", data[offset : offset + 2])[0]
            end = data.find(b"\x00", offset, min(len(data), offset + 256))
            if end > offset:
                original_name = data[offset:end].decode("latin-1", "replace")
        isize = struct.unpack("<I", data[-4:])[0] if len(data) >= 18 else 0
        archive.update(
            {
                "entries": 1,
                "total_uncompressed_bytes": isize,
                "largest_entry_bytes": isize,
                "max_compression_ratio": round(min(isize / max(1, len(data)), 999_999.0), 2),
                "sample_entries": [_clean_name(original_name)] if original_name else [],
            }
        )
    gaps.append("gzip_container_not_deeply_parsed")
    return archive, gaps


def inspect_bytes(
    data: bytes,
    filename: str | None = None,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_archive_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_uncompressed: int = DEFAULT_MAX_UNCOMPRESSED,
    max_compression_ratio: float = DEFAULT_MAX_RATIO,
) -> dict[str, Any]:
    """Inspect ``data`` statically and return a JSON-safe dict matching FileInspectionResult."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("data must be bytes")
    raw = bytes(data)
    if len(raw) > max_bytes:
        raise FileTooLargeError(f"file exceeds the {max_bytes}-byte inspection limit")
    limits = {
        "max_bytes": int(max_bytes),
        "max_archive_entries": int(max_archive_entries),
        "max_total_uncompressed": int(max_total_uncompressed),
        "max_compression_ratio": float(max_compression_ratio),
        "max_archive_depth": _MAX_ARCHIVE_DEPTH,
        "max_rels_part_bytes": MAX_RELS_BYTES,
    }
    safe_filename, extension = _base_extension(filename)
    detected = sniff_type(raw)
    if detected == "ole":
        if extension in (".doc", ".dot"):
            detected = "ole_doc"
        elif extension in (".xls", ".xlt"):
            detected = "ole_xls"
        elif extension in (".ppt", ".pps"):
            detected = "ole_ppt"
        elif extension == ".msg":
            detected = "ole_msg"

    is_archive = detected in ("zip", "docx", "xlsx", "pptx", "odt", "ods", "odp", "apk", "jar", "gzip", "7z", "rar", "bzip2", "xz", "tar")
    archive: dict[str, Any] | None = None
    document: dict[str, Any] | None = None
    macro_flags: list[str] = []
    risk_flags: list[str] = []
    coverage_gaps: list[str] = []
    embedded_objects = 0
    analyzable = True
    doc_flags: list[str] = []

    if detected == "empty":
        coverage_gaps.append("empty_file")
        analyzable = False
    elif detected == "zip":
        archive, document, macro_flags, gaps, embedded_objects, unanalyzable = _inspect_zip(raw, limits)
        coverage_gaps.extend(gaps)
        analyzable = analyzable and not unanalyzable
        detected = str(archive.get("format") or "zip")
        if document is not None:
            doc_flags = list(document.get("flags") or [])
    elif detected in ("ole_doc", "ole_xls", "ole_ppt", "ole_msg", "ole"):
        document, doc_flags, gaps, embedded_objects = _inspect_ole(raw, extension)
        coverage_gaps.extend(gaps)
    elif detected == "pdf":
        document, doc_flags, gaps, embedded_objects, encrypted = _inspect_pdf(raw)
        coverage_gaps.extend(gaps)
        if encrypted:
            analyzable = False
    elif detected == "rtf":
        document, doc_flags, gaps, embedded_objects = _inspect_rtf(raw)
        coverage_gaps.extend(gaps)
    elif detected == "tar":
        archive, gaps, unanalyzable = _inspect_tar(raw, limits)
        coverage_gaps.extend(gaps)
        analyzable = analyzable and not unanalyzable
    elif detected == "gzip":
        archive, gaps = _inspect_gzip(raw)
        coverage_gaps.extend(gaps)
    elif detected in ("7z", "rar", "bzip2", "xz"):
        archive = _empty_archive(detected)
        archive["truncated"] = True
        coverage_gaps.append(f"{detected}_container_not_deeply_parsed")
        analyzable = False

    # Extension / MIME mismatch and filename tricks.
    extension_mismatch = False
    if extension:
        expected = EXTENSION_TYPES.get(extension)
        if expected is not None and detected not in expected:
            extension_mismatch = True
        if safe_filename and _DOUBLE_EXT_RE.search(safe_filename):
            risk_flags.append("double_extension")

    if archive is not None and detected in ("tar", "gzip", "7z", "rar", "bzip2", "xz"):
        archive["format"] = archive.get("format") or detected
    if archive is not None and archive.get("encrypted"):
        risk_flags.append("archive_encrypted")
    if archive is not None and archive.get("suspicious_paths"):
        risk_flags.append("archive_path_traversal_or_absolute_paths")
    if archive is not None and "archive_limits_exceeded_not_fully_inspected" in coverage_gaps:
        risk_flags.append("archive_bomb_or_limit_exceeded")
    if macro_flags:
        risk_flags.append("macro_capable_document")
        risk_flags.append("vba_macro_indicators")
    if extension_mismatch:
        risk_flags.append("extension_mismatch")
    if detected in _EXECUTABLE_TYPES:
        risk_flags.append("executable_binary")
    for flag in doc_flags:
        if flag.startswith("pdf_"):
            risk_flags.append(flag)
        elif flag in ("external_relationships", "activex_control", "ole_embedded_object_markers"):
            risk_flags.append(flag)
        elif flag.startswith("ole_vba") or flag.startswith("ole_auto_exec"):
            risk_flags.append(flag)
        elif flag.startswith("rtf_"):
            risk_flags.append(flag)
    if embedded_objects > 0 and document is not None and document.get("kind") != "pdf":
        risk_flags.append("embedded_objects_present")
    if detected == "html":
        lowered = raw[:8192].lower()
        if b"<script" in lowered:
            risk_flags.append("html_script_tag")
        if b"<iframe" in lowered:
            risk_flags.append("html_iframe_tag")
        if b"http://" in lowered or b"https://" in lowered:
            risk_flags.append("html_external_references")
    if detected == "xml" and b"<!entity" in raw[:8192].lower():
        risk_flags.append("xml_entity_declaration")

    risk_flags = list(dict.fromkeys(risk_flags))
    coverage_gaps = list(dict.fromkeys(coverage_gaps))
    mime_guess = _MIME_BY_TYPE.get(detected, "application/octet-stream")

    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "sha1": hashlib.sha1(raw).hexdigest(),  # noqa: S324 - evidence identifier, not security control
        "md5": hashlib.md5(raw).hexdigest(),  # noqa: S324 - compatibility hash only
        "size": len(raw),
        "filename": safe_filename,
        "extension": extension,
        "detected_type": detected,
        "mime_guess": mime_guess,
        "magic_hex": raw[:_MAGIC_HEX_BYTES].hex(),
        "extension_mismatch": extension_mismatch,
        "is_archive": is_archive,
        "archive": archive,
        "document": document,
        "macro_flags": macro_flags,
        "risk_flags": risk_flags,
        "coverage_gaps": coverage_gaps,
        "embedded_objects": int(embedded_objects),
        "analyzable": bool(analyzable),
        "limits": limits,
    }


class FileInspector:
    """Thin class wrapper so services can inject limits once."""

    def __init__(
        self,
        *,
        max_bytes: int = DEFAULT_MAX_BYTES,
        max_archive_entries: int = DEFAULT_MAX_ENTRIES,
        max_total_uncompressed: int = DEFAULT_MAX_UNCOMPRESSED,
        max_compression_ratio: float = DEFAULT_MAX_RATIO,
    ) -> None:
        self.max_bytes = int(max_bytes)
        self.max_archive_entries = int(max_archive_entries)
        self.max_total_uncompressed = int(max_total_uncompressed)
        self.max_compression_ratio = float(max_compression_ratio)

    def inspect(self, data: bytes, filename: str | None = None) -> dict[str, Any]:
        return inspect_bytes(
            data,
            filename,
            max_bytes=self.max_bytes,
            max_archive_entries=self.max_archive_entries,
            max_total_uncompressed=self.max_total_uncompressed,
            max_compression_ratio=self.max_compression_ratio,
        )


__all__ = [
    "DEFAULT_MAX_BYTES",
    "DEFAULT_MAX_ENTRIES",
    "DEFAULT_MAX_RATIO",
    "DEFAULT_MAX_UNCOMPRESSED",
    "EXTENSION_TYPES",
    "FileInspector",
    "FileTooLargeError",
    "inspect_bytes",
    "sniff_type",
]
