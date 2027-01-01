"""Bounded static file analyzer (docs/02 §7.5).

Files are only inspected as bytes in memory. Nothing is executed, opened by an office
suite, rendered, or extracted to disk. Archive reads are capped by entry count, read size
and total read budget. Dynamic behavior is always reported as a coverage gap.
"""

from __future__ import annotations

import hashlib
import io
import re
import zipfile
from typing import Any

from schemas.detection import DetectionResult, ExtractedIndicator, Finding

from detection import constants as C
from detection.normalization import (
    bounded_excerpt,
    clean_finding,
    dedupe_indicators,
    gap_finding,
    make_indicator,
    positive_finding,
    safe_filename,
    strip_control_chars,
)

SOURCE_FILE_STATIC = f"{C.SOURCE_RULE}:file_static"
SOURCE_FILE_GAP = "coverage:file_static"

STRICT_MACRO_EXTENSIONS = frozenset({"docm", "xlsm", "pptm", "dotm", "xlam", "ppam", "xltm", "potm", "xlsb"})
LEGACY_OFFICE_EXTENSIONS = frozenset({"doc", "xls", "ppt", "dot", "xlt", "pot"})
ARCHIVE_EXTENSIONS_LOCAL = frozenset({"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab", "iso", "img", "jar", "apk"})
NESTED_ARCHIVE_EXTENSIONS = frozenset({"zip", "rar", "7z", "tar", "gz", "tgz", "bz2", "xz", "cab", "iso", "jar", "apk"})

MAGIC_MIME: dict[str, str] = {
    "pdf": "application/pdf",
    "zip": "application/zip",
    "docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "docm": "application/vnd.ms-word.document.macroEnabled.12",
    "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "xlsm": "application/vnd.ms-excel.sheet.macroEnabled.12",
    "pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "pptm": "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
    "odt": "application/vnd.oasis.opendocument.text",
    "ods": "application/vnd.oasis.opendocument.spreadsheet",
    "odp": "application/vnd.oasis.opendocument.presentation",
    "apk": "application/vnd.android.package-archive",
    "jar": "application/java-archive",
    "ole": "application/x-ole-storage",
    "pe": "application/vnd.microsoft.portable-executable",
    "elf": "application/x-executable",
    "macho": "application/x-mach-binary",
    "java_class": "application/java-vm",
    "rtf": "application/rtf",
    "html": "text/html",
    "svg": "image/svg+xml",
    "script": "text/plain",
    "image_png": "image/png",
    "image_jpeg": "image/jpeg",
    "image_gif": "image/gif",
    "image_webp": "image/webp",
    "image_bmp": "image/bmp",
    "image_tiff": "image/tiff",
    "image_ico": "image/x-icon",
    "text": "text/plain",
    "xml": "application/xml",
    "unknown": "application/octet-stream",
    "empty": "inode/x-empty",
}

_MAGIC_EXPECTED_EXTENSIONS: dict[str, frozenset[str]] = {
    "pdf": frozenset({"pdf"}),
    "zip": frozenset({"zip", "jar", "apk", "odt", "ods", "odp", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "whl", "xpi", "crx", "epub"}),
    "docx": frozenset({"docx", "docm", "dotx", "dotm"}),
    "xlsx": frozenset({"xlsx", "xlsm", "xltx", "xltm"}),
    "pptx": frozenset({"pptx", "pptm", "potx", "potm", "ppsx", "ppsm"}),
    "odt": frozenset({"odt", "ott", "docx"}),
    "ods": frozenset({"ods", "ots", "xlsx"}),
    "odp": frozenset({"odp", "otp", "pptx"}),
    "apk": frozenset({"apk", "xapk", "apks"}),
    "jar": frozenset({"jar", "war", "ear"}),
    "ole": frozenset({"doc", "xls", "ppt", "dot", "xlt", "pot", "msi", "msg", "vsd", "pub"}),
    "pe": frozenset({"exe", "dll", "scr", "sys", "com", "cpl", "ocx", "drv", "efi", "msi", "mui"}),
    "elf": frozenset({"elf", "bin", "so", "o", "out", "sh", "run"}),
    "macho": frozenset({"macho", "bin", "dmg", "app", "dylib"}),
    "java_class": frozenset({"class", "jar"}),
    "rtf": frozenset({"rtf", "doc"}),
    "html": frozenset({"html", "htm", "xhtml", "shtml", "mht", "mhtml"}),
    "svg": frozenset({"svg", "html", "htm"}),
    "script": frozenset(C.SCRIPT_EXTENSIONS),
    "image_png": frozenset({"png"}),
    "image_jpeg": frozenset({"jpg", "jpeg", "jpe", "jfif"}),
    "image_gif": frozenset({"gif"}),
    "image_webp": frozenset({"webp"}),
    "image_bmp": frozenset({"bmp", "dib"}),
    "image_tiff": frozenset({"tif", "tiff"}),
    "image_ico": frozenset({"ico"}),
    "text": frozenset({"txt", "text", "log", "csv", "md", "json", "xml", "yaml", "yml", "ini", "conf", "cfg", "eml", "html", "htm", "js", "py", "sh", "ps1", "bat", "cmd", "vbs", "php", "css", "ts", "sql", "rtf"}),
    "xml": frozenset({"xml", "xsl", "xslt", "svg", "xhtml", "config", "plist", "rss", "atom"}),
    "unknown": frozenset(),
}

_PDF_PATTERNS: tuple[tuple[str, re.Pattern[bytes], float, str, str], ...] = (
    ("javascript", re.compile(rb"/javascript(?![a-z])", re.IGNORECASE), 0.60, "PDF contains JavaScript", "Embedded JavaScript in a PDF can run when the document is opened in a vulnerable or permissive viewer."),
    ("open_action", re.compile(rb"/openaction(?![a-z])", re.IGNORECASE), 0.48, "PDF defines an automatic OpenAction", "An OpenAction can execute script or open a URL when the PDF is opened."),
    ("additional_actions", re.compile(rb"/aa(?![a-z])"), 0.45, "PDF defines additional automatic actions", "Additional-action (/AA) dictionaries can trigger actions on page open or focus."),
    ("launch", re.compile(rb"/launch(?![a-z])", re.IGNORECASE), 0.72, "PDF contains a Launch action", "A Launch action can attempt to run an external program or file when the document is opened."),
    ("embedded_file", re.compile(rb"/embeddedfile(?![a-z])|/filespec(?![a-z])", re.IGNORECASE), 0.62, "PDF contains embedded file indicators", "Embedded files can hide executables or documents inside a benign-looking PDF."),
    ("xfa_rich_media", re.compile(rb"/xfa(?![a-z])|/richmedia(?![a-z])", re.IGNORECASE), 0.42, "PDF contains XFA forms or rich media", "XFA forms and rich media enlarge the attack surface of a PDF viewer."),
)

_MACRO_UTF16_MARKERS = (
    "VBA".encode("utf-16le"),
    "_VBA_PROJECT".encode("utf-16le"),
    "Macros".encode("utf-16le"),
)


class FileSizeLimitError(ValueError):
    """Raised when input exceeds the configured static-analysis size limit."""

    def __init__(self, size: int, limit: int) -> None:
        self.size = size
        self.limit = limit
        super().__init__(f"file size {size} bytes exceeds static analysis limit of {limit} bytes")


def _extensions_from_filename(filename: str | None) -> tuple[list[str], str | None]:
    if not filename or "." not in filename:
        return [], None
    base = filename.strip().lower()
    if base.startswith(".") and base.count(".") == 1:
        return [], None
    parts = base.split(".")
    exts = [p for p in parts[1:] if p]
    return exts, (exts[-1] if exts else None)


def _looks_textual(data: bytes, sample_size: int = 4096) -> bool:
    sample = data[:sample_size]
    if not sample:
        return False
    if b"\x00" in sample:
        return False
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 0x80)
    return printable / len(sample) >= 0.85


def _sniff_magic(data: bytes, ext: str | None) -> str:
    if not data:
        return "empty"
    head = data[:16]
    if data.startswith(b"%PDF-") or (b"%PDF-" in data[:1024]):
        return "pdf"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06") or head.startswith(b"PK\x07\x08"):
        return "zip"
    if head.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        return "ole"
    if data.startswith(b"\x7fELF"):
        return "elf"
    if data[:2] == b"MZ":
        return "pe"
    if head in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):
        return "macho"
    if head.startswith(b"\xca\xfe\xba\xbe"):
        # Java class: minor_version(2)=0, major_version(2) in 45..80. Mach-O fat: nfat_arch small.
        if len(data) >= 8 and data[4:6] == b"\x00\x00" and 45 <= int.from_bytes(data[6:8], "big") <= 80:
            return "java_class"
        return "macho"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image_png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image_jpeg"
    if data.startswith(b"GIF87a") or data.startswith(b"GIF89a"):
        return "image_gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image_webp"
    if data.startswith(b"BM"):
        return "image_bmp"
    if data[:4] in (b"II*\x00", b"MM\x00*"):
        return "image_tiff"
    if data[:4] == b"\x00\x00\x01\x00":
        return "image_ico"
    if data.startswith(b"{\\rtf"):
        return "rtf"
    if data.startswith(b"#!"):
        return "script"

    if _looks_textual(data, 2048):
        text_head = data[:4096].decode("utf-8", errors="ignore").lstrip("\ufeff \t\r\n").lower()
        if text_head.startswith("<svg") or ("<svg" in text_head[:512] and text_head.startswith(("<?xml", "<!doctype svg"))):
            return "svg"
        if text_head.startswith(("<!doctype html", "<html", "<head", "<body")) or "<html" in text_head[:1024]:
            return "html"
        if "<script" in text_head[:1024] and ("</script>" in text_head or "<body" in text_head or "<div" in text_head):
            return "html"
        if text_head.startswith("<?xml"):
            return "xml"
        if ext in C.SCRIPT_EXTENSIONS:
            return "script"
        return "text"
    if ext in C.SCRIPT_EXTENSIONS:
        return "script"
    return "unknown"


def _zip_name_list(names: list[str], limit: int = 20) -> list[str]:
    out: list[str] = []
    for raw in names[:limit]:
        cleaned = strip_control_chars(str(raw))
        out.append(cleaned[:160])
    return out


def _entry_extension(name: str) -> str | None:
    base = name.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if "." not in base:
        return None
    ext = base.rsplit(".", 1)[-1]
    return ext if re.fullmatch(r"[a-z0-9]{1,12}", ext) else None


def _analyze_archive(
    data: bytes,
    ext: str | None,
    findings: list[Finding],
    blockers: list[tuple[str, str, dict[str, Any] | None, None]],
) -> tuple[dict[str, Any], str | None, bool]:
    """Inspect a ZIP/OOXML/ODF/JAR/APK archive. Returns (summary, subtype, clean_ok)."""
    summary: dict[str, Any] = {
        "container": "zip",
        "entry_count": 0,
        "inspected_entries": 0,
        "total_uncompressed_size": 0,
        "compressed_size": len(data),
        "inspection_truncated": False,
        "read_budget_truncated": False,
        "bytes_read_while_inspecting": 0,
        "encrypted_entry_count": 0,
        "office_kind": None,
        "supplied_extension": ext,
    }
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError, EOFError) as exc:
        blockers.append((
            "Archive structure could not be parsed",
            f"The ZIP container could not be opened ({type(exc).__name__}); its contents were not inspected.",
            {"check": "archive_parse_error", "error_type": type(exc).__name__},
            None,
        ))
        summary["parsed"] = False
        return summary, None, False

    with zf:
        try:
            infos = zf.infolist()
        except Exception as exc:  # malformed central directory
            blockers.append((
                "Archive entry list could not be read",
                f"The ZIP central directory could not be read ({type(exc).__name__}).",
                {"check": "archive_directory_error", "error_type": type(exc).__name__},
                None,
            ))
            summary["parsed"] = False
            return summary, None, False

        entry_count = len(infos)
        inspect = infos[: C.MAX_ARCHIVE_ENTRIES_INSPECTED]
        truncated_entries = entry_count > len(inspect)
        total_uncompressed = sum(int(getattr(info, "file_size", 0) or 0) for info in infos)
        encrypted_infos = [info for info in infos if int(getattr(info, "flag_bits", 0) or 0) & 0x1]
        names_raw = [str(info.filename) for info in infos]
        names_lower = [n.replace("\\", "/").lower() for n in names_raw]
        inspected_names_lower = [str(info.filename).replace("\\", "/").lower() for info in inspect]

        summary.update(
            {
                "parsed": True,
                "entry_count": entry_count,
                "inspected_entries": len(inspect),
                "total_uncompressed_size": total_uncompressed,
                "inspection_truncated": truncated_entries,
                "encrypted_entry_count": len(encrypted_infos),
                "entry_names_sample": _zip_name_list(names_raw, 20),
            }
        )
        clean_ok = True

        if truncated_entries:
            summary["inspection_truncated"] = True
            blockers.append((
                "Archive inspection truncated at entry-count cap",
                f"The archive lists {entry_count} entries; only the first {C.MAX_ARCHIVE_ENTRIES_INSPECTED} names were inspected. Remaining entries are unchecked.",
                {"check": "archive_inspection_truncated", "entry_count": entry_count, "inspected_entries": len(inspect)},
                None,
            ))
        if encrypted_infos:
            blockers.append((
                "Archive contains encrypted entries",
                f"{len(encrypted_infos)} of {entry_count} entries are password-protected, so their contents could not be inspected. Encrypted archives are unanalyzable, not clean.",
                {"check": "archive_encrypted_entries", "encrypted_entry_count": len(encrypted_infos)},
                None,
            ))

        # --- Bounded reads (names only + capped bytes per entry) ------------
        chunks: dict[str, bytes] = {}
        read_budget = C.MAX_ARCHIVE_TOTAL_READ_BYTES
        total_read = 0
        read_errors = 0
        for info in inspect:
            if getattr(info, "is_dir", lambda: False)():
                continue
            name_l = str(info.filename).replace("\\", "/").lower()
            if int(getattr(info, "flag_bits", 0) or 0) & 0x1:
                continue  # encrypted: cannot read without a password
            if read_budget <= 0:
                summary["read_budget_truncated"] = True
                break
            want = min(65536 if name_l.endswith(".rels") or name_l.endswith("document.xml") or name_l == "mimetype" else C.MAX_ARCHIVE_ENTRY_READ_BYTES, read_budget)
            if want <= 0:
                break
            try:
                with zf.open(info, "r") as handle:
                    chunk = handle.read(want)
            except Exception:
                read_errors += 1
                continue
            if chunk:
                chunks[name_l] = chunk
                total_read += len(chunk)
                read_budget -= len(chunk)
        summary["bytes_read_while_inspecting"] = total_read
        if read_errors:
            summary["entry_read_errors"] = read_errors
            blockers.append((
                "Some archive entries could not be read",
                f"{read_errors} archive entries failed to decompress under bounded reading (corrupt or unsupported compression).",
                {"check": "archive_entry_read_errors", "read_errors": read_errors},
                None,
            ))
            clean_ok = False

        # --- Office / package subtype ---------------------------------------
        name_set = set(names_lower)
        subtype: str | None = None
        mimetype_chunk = chunks.get("mimetype", b"")[:200].lower()
        if "androidmanifest.xml" in name_set and "classes.dex" in name_set:
            subtype = "apk"
        elif any(n.startswith("word/") for n in names_lower) and "[content_types].xml" in name_set:
            subtype = "docx"
        elif any(n.startswith("xl/") for n in names_lower) and "[content_types].xml" in name_set:
            subtype = "xlsx"
        elif any(n.startswith("ppt/") for n in names_lower) and "[content_types].xml" in name_set:
            subtype = "pptx"
        elif mimetype_chunk.startswith(b"application/vnd.oasis.opendocument.text"):
            subtype = "odt"
        elif mimetype_chunk.startswith(b"application/vnd.oasis.opendocument.spreadsheet"):
            subtype = "ods"
        elif mimetype_chunk.startswith(b"application/vnd.oasis.opendocument.presentation"):
            subtype = "odp"
        elif "meta-inf/manifest.mf" in name_set:
            subtype = "jar"
        office_subtypes = {"docx", "xlsx", "pptx", "odt", "ods", "odp"}
        summary["office_kind"] = subtype if subtype in office_subtypes else None
        summary["archive_kind"] = subtype or "zip"
        is_office = subtype in office_subtypes
        is_package = subtype in {"jar", "apk"}
        if is_package:
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.55,
                    reliability=0.86,
                    source_name=SOURCE_FILE_STATIC,
                    title=f"Archive is a {subtype.upper()} application package",
                    summary=f"ZIP structure with manifest/classes indicates a {subtype.upper()} package; executable application packages should be treated as untrusted code.",
                    payload={"check": "application_package", "package_type": subtype, "entry_count": entry_count},
                )
            )
            clean_ok = False

        # --- ZIP bomb indicators --------------------------------------------
        bomb_reasons: list[str] = []
        bomb_severity = 0.0
        if entry_count > C.MAX_ARCHIVE_BOMB_ENTRIES_HIGH:
            bomb_reasons.append(f"{entry_count} entries (very high)")
            bomb_severity = max(bomb_severity, 0.85)
        elif entry_count > C.MAX_ARCHIVE_BOMB_ENTRIES:
            bomb_reasons.append(f"{entry_count} entries (high)")
            bomb_severity = max(bomb_severity, 0.65)
        if total_uncompressed > C.MAX_ARCHIVE_BOMB_UNCOMPRESSED_HIGH:
            bomb_reasons.append(f"declared uncompressed size {total_uncompressed} bytes (very high)")
            bomb_severity = max(bomb_severity, 0.85)
        elif total_uncompressed > C.MAX_ARCHIVE_BOMB_UNCOMPRESSED:
            bomb_reasons.append(f"declared uncompressed size {total_uncompressed} bytes (high)")
            bomb_severity = max(bomb_severity, 0.60)
        ratio = total_uncompressed / max(1, len(data))
        summary["compression_ratio"] = round(ratio, 2)
        if total_uncompressed > 10 * 1024 * 1024 and ratio > C.MAX_ARCHIVE_BOMB_RATIO_HIGH:
            bomb_reasons.append(f"compression ratio {ratio:.0f}:1 (extreme)")
            bomb_severity = max(bomb_severity, 0.90)
        elif total_uncompressed > 10 * 1024 * 1024 and ratio > C.MAX_ARCHIVE_BOMB_RATIO:
            bomb_reasons.append(f"compression ratio {ratio:.0f}:1 (high)")
            bomb_severity = max(bomb_severity, 0.72)
        if bomb_reasons:
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=min(0.95, bomb_severity),
                    reliability=0.86,
                    source_name=SOURCE_FILE_STATIC,
                    title="Archive structure suggests a zip bomb (decompression bomb)",
                    summary="Archive metadata reports: " + "; ".join(bomb_reasons) + ". Nothing was extracted; do not open or unpack this archive.",
                    payload={
                        "check": "zip_bomb",
                        "reasons": bomb_reasons,
                        "entry_count": entry_count,
                        "total_uncompressed_size": total_uncompressed,
                        "compressed_size": len(data),
                        "compression_ratio": round(ratio, 2),
                    },
                )
            )
            clean_ok = False

        # --- Path traversal ---------------------------------------------------
        traversal: list[str] = []
        for name in names_raw:
            normalized = name.replace("\\", "/")
            parts = [p for p in normalized.split("/") if p not in ("", ".")]
            if (
                ".." in parts
                or normalized.startswith("/")
                or name.startswith("\\")
                or re.match(r"^[A-Za-z]:", normalized)
            ):
                traversal.append(bounded_excerpt(name, 160))
        if traversal:
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.62,
                    reliability=0.90,
                    source_name=SOURCE_FILE_STATIC,
                    title="Archive entry uses path traversal or an absolute path",
                    summary="One or more archive entry names contain '..' segments, a leading slash or a drive letter. This is a classic archive path-traversal (zip-slip) attempt.",
                    payload={"check": "archive_path_traversal", "traversal_entries": traversal[:10], "traversal_count": len(traversal)},
                )
            )
            clean_ok = False

        # --- Office macro / active content indicators -------------------------
        if is_office or any(n.endswith("vbaproject.bin") for n in names_lower):
            vba_entries = [names_raw[i] for i, n in enumerate(names_lower) if n.endswith("vbaproject.bin") or n.endswith("vbadata.xml")]
            if vba_entries:
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=0.85,
                        reliability=0.92,
                        source_name=SOURCE_FILE_STATIC,
                        title="Office document embeds a VBA macro project",
                        summary="The document contains vbaProject.bin/vbaData.xml parts, which hold VBA macro code that can run when macros are enabled.",
                        payload={"check": "office_vba_macro", "macro_parts": _zip_name_list(vba_entries, 10), "office_kind": subtype},
                    )
                )
                clean_ok = False

            active_parts: list[str] = []
            for i, n in enumerate(names_lower):
                base = n.rsplit("/", 1)[-1]
                if (
                    "/activex/" in n
                    or base.startswith("activex")
                    or "/macrosheets/" in n
                    or "/dde/" in n
                    or n.endswith("/vbaproject.bin")
                ):
                    active_parts.append(names_raw[i])
                if (n.startswith("basic/") or "/basic/" in n) and n.endswith(".xml") and ("script" in n or "module" in n or "standard" in n):
                    active_parts.append(names_raw[i])
            # Legacy/dde auto-link parts
            for i, n in enumerate(names_lower):
                if "vbaproject.bin" in n and names_raw[i] not in active_parts:
                    active_parts.append(names_raw[i])
            if active_parts:
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=0.62,
                        reliability=0.86,
                        source_name=SOURCE_FILE_STATIC,
                        title="Office document contains ActiveX, macro-sheet or macro-code parts",
                        summary="ActiveX controls, macro sheets or Basic macro parts can execute code or fetch content when the document is opened.",
                        payload={"check": "office_macro_or_activex_parts", "parts": _zip_name_list(active_parts, 15)},
                    )
                )
                clean_ok = False

            embeddings = [names_raw[i] for i, n in enumerate(names_lower) if "/embeddings/" in n or n.startswith("embeddings/")]
            if embeddings:
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=0.55,
                        reliability=0.85,
                        source_name=SOURCE_FILE_STATIC,
                        title="Office document contains embedded objects",
                        summary="Embedded OLE objects/files inside an Office document can hide executables, scripts or phishing content.",
                        payload={"check": "office_embedded_objects", "embedded_parts": _zip_name_list(embeddings, 10), "embedded_count": len(embeddings)},
                    )
                )
                clean_ok = False

            # External relationships (remote templates / linked content)
            external_files: list[str] = []
            for name_l, chunk in chunks.items():
                if name_l.endswith(".rels"):
                    low = chunk.lower()
                    if b'targetmode="external"' in low or b"targetmode='external'" in low:
                        if b"http://" in low or b"https://" in low or b"//" in low:
                            external_files.append(name_l[:160])
            if external_files:
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=0.45,
                        reliability=0.78,
                        source_name=SOURCE_FILE_STATIC,
                        title="Office document references external content through relationship targets",
                        summary="Relationship parts mark targets as external (remote templates, images or linked objects). Opening the document may contact attacker-controlled hosts; nothing was fetched during analysis.",
                        payload={"check": "office_external_relationships", "relationship_parts": external_files[:10]},
                    )
                )
                clean_ok = False

            doc_xml = chunks.get("word/document.xml", b"")
            if doc_xml and (b"DDEAUTO" in doc_xml.upper() or b" DDE " in doc_xml.upper()):
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=0.58,
                        reliability=0.80,
                        source_name=SOURCE_FILE_STATIC,
                        title="Office document contains DDE field instructions",
                        summary="DDE/DDEAUTO field codes can make an Office document request data or execute commands through another application when fields update.",
                        payload={"check": "office_dde_field", "part": "word/document.xml"},
                    )
                )
                clean_ok = False

        # Macro-enabled extension (for Office containers)
        if ext in STRICT_MACRO_EXTENSIONS and (is_office or ext in {"docm", "xlsm", "pptm", "dotm", "xlam", "ppam", "xltm", "potm", "xlsb"}):
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.50,
                    reliability=0.85,
                    source_name=SOURCE_FILE_STATIC,
                    title=f"Macro-enabled Office file extension (.{ext})",
                    summary=f"The file uses the macro-enabled Office extension .{ext}. Documents with this extension are designed to carry VBA macros, so only enable macros if the file is fully trusted.",
                    payload={"check": "macro_enabled_extension", "extension": ext, "office_kind": subtype},
                )
            )
            clean_ok = False

        # --- Executable / script entries -------------------------------------
        executable_names: list[str] = []
        nested_names: list[str] = []
        for i, n in enumerate(inspected_names_lower):
            entry_ext = _entry_extension(n)
            raw_name = names_raw[i]
            if entry_ext in C.EXECUTABLE_EXTENSIONS and entry_ext not in {"js"} or entry_ext in {"js", "vbs", "vbe", "wsf", "wsh", "hta", "ps1", "bat", "cmd", "jar", "apk", "exe", "scr", "dll", "lnk", "msi"}:
                if entry_ext in C.EXECUTABLE_EXTENSIONS:
                    executable_names.append(raw_name)
            if entry_ext in NESTED_ARCHIVE_EXTENSIONS and not is_office:
                nested_names.append(raw_name)
        summary["nested_archive_entries"] = _zip_name_list(nested_names, 10)

        executable_magic: list[dict[str, str]] = []
        for name_l, chunk in chunks.items():
            if not chunk:
                continue
            entry_magic = _sniff_magic(chunk, _entry_extension(name_l))
            if entry_magic in {"pe", "elf", "macho", "java_class"} or (entry_magic == "script" and chunk.startswith(b"#!")):
                executable_magic.append({"entry": bounded_excerpt(name_l, 120), "magic_type": entry_magic})

        if executable_names or executable_magic:
            payload = {
                "check": "archive_executable_entries",
                "executable_entries": _zip_name_list(executable_names, 10),
                "executable_magic_entries": executable_magic[:10],
                "executable_entry_count": len(executable_names) + len(executable_magic),
            }
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.72 if executable_magic else 0.66,
                    reliability=0.88,
                    source_name=SOURCE_FILE_STATIC,
                    title="Archive contains executable or script entries",
                    summary="The archive includes executable/script files (by extension or magic bytes). Archives are commonly used to deliver droppers and malware.",
                    payload=payload,
                )
            )
            clean_ok = False

        if nested_names:
            blockers.append((
                "Nested archives were not recursively inspected",
                "The archive contains nested archive entries; they were recorded by name only and not opened or extracted.",
                {"check": "nested_archives_not_inspected", "entries": _zip_name_list(nested_names, 10)},
                None,
            ))
            clean_ok = False

        # ODF macro/dde hints
        if is_office and any(n in {"basic/standard/module1.xml", "basic/script-lc/basic/module1.xml"} or (n.endswith(".xml") and ("basic/" in n or "basic/standard" in n)) for n in names_lower):
            if not any(f.payload.get("check") == "office_macro_or_activex_parts" for f in findings):
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=0.60,
                        reliability=0.84,
                        source_name=SOURCE_FILE_STATIC,
                        title="ODF document contains Basic macro code",
                        summary="The OpenDocument package includes Basic macro parts that can run when macros are enabled.",
                        payload={"check": "office_odf_macro", "office_kind": subtype},
                    )
                )
                clean_ok = False

        summary["chunks_inspected"] = sorted(chunks.keys())[:20]
        return summary, subtype, clean_ok


def analyze_file(
    data: bytes,
    filename: str | None = None,
    *,
    max_bytes: int = C.MAX_FILE_ANALYSIS_BYTES,
) -> DetectionResult:
    """Statically inspect file bytes without executing, rendering or extracting them."""
    if isinstance(data, (bytearray, memoryview)):
        data = bytes(data)
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")
    if not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer")
    if len(data) > max_bytes:
        raise FileSizeLimitError(len(data), max_bytes)

    warnings: list[str] = []
    clean_name = safe_filename(filename)
    if clean_name != (filename.strip().replace("\\", "/").split("/")[-1] if isinstance(filename, str) else filename):
        warnings.append("Filename was sanitized (path/control characters removed).")
    exts, ext = _extensions_from_filename(clean_name)
    findings: list[Finding] = []
    blockers: list[tuple[str, str, dict[str, Any] | None, None]] = []
    gap_items: list[tuple[str, str, dict[str, Any]]] = []

    def add_gap(title: str, summary: str, payload: dict[str, Any] | None = None) -> None:
        gap_items.append((title, summary, payload or {}))

    sha256 = hashlib.sha256(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()  # noqa: S324 - legacy indicator matching only
    sha1 = hashlib.sha1(data).hexdigest()  # noqa: S324 - legacy indicator matching only

    magic_type = _sniff_magic(data, ext)
    office_kind: str | None = None
    summary: dict[str, Any] = {
        "filename": clean_name,
        "extensions": exts,
        "extension": ext,
        "size_bytes": len(data),
        "sha256": sha256,
        "md5": md5,
        "sha1": sha1,
        "magic_type": magic_type,
        "mime_guess": MAGIC_MIME.get(magic_type, "application/octet-stream"),
        "static_only": True,
        "sandbox_executed": False,
        "signature_match": None,
        "archive": None,
        "pdf": None,
        "rtf": None,
        "html": None,
        "ole": None,
        "encrypted": False,
    }
    clean_allowed = True
    clean_title = ""
    clean_summary = ""
    clean_reliability = 0.78
    clean_payload: dict[str, Any] = {}

    # --- Known malware test signature (EICAR) -------------------------------
    if C.EICAR_SIGNATURE in data:
        summary["signature_match"] = "EICAR-Test-File"
        findings.append(
            positive_finding(
                category="file_static",
                severity=1.0,
                reliability=0.98,
                source_name=SOURCE_FILE_STATIC,
                title="Known malware test signature detected (EICAR)",
                summary="The file contains the EICAR antivirus test pattern. It is an inert, harmless industry-standard test string, but it is treated as a confirmed malware signature match for detection testing.",
                payload={
                    "check": "known_malware_signature",
                    "known_malware_signature": True,
                    "signature": "EICAR-Test-File",
                    "match_offset": data.find(C.EICAR_SIGNATURE),
                },
            )
        )
        clean_allowed = False

    # --- Filename heuristics -------------------------------------------------
    if clean_name and any(ord(ch) in C.BIDI_CONTROL_CODEPOINTS or ord(ch) in C.ZERO_WIDTH_CODEPOINTS or ord(ch) < 32 for ch in filename):  # type: ignore[union-attr]
        findings.append(
            positive_finding(
                category="file_static",
                severity=0.60,
                reliability=0.90,
                source_name=SOURCE_FILE_STATIC,
                title="Filename contains bidirectional or invisible control characters",
                summary="Right-to-left override or zero-width characters can disguise the real file extension when displayed.",
                payload={"check": "filename_bidi_controls", "filename_excerpt": bounded_excerpt(clean_name or "", 120)},
            )
        )
        clean_allowed = False

    if len(exts) >= 2:
        penultimate, final = exts[-2], exts[-1]
        if final in (C.EXECUTABLE_EXTENSIONS | {"zip", "rar", "7z", "iso", "img", "lnk"}) or (penultimate in C.DOCUMENT_LIKE_EXTENSIONS and final not in C.DOCUMENT_LIKE_EXTENSIONS):
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.65,
                    reliability=0.90,
                    source_name=SOURCE_FILE_STATIC,
                    title="File uses a double extension",
                    summary=f"The filename ends with '.{penultimate}.{final}', a technique used to make an executable or archive look like a document.",
                    payload={"check": "double_extension", "extensions": exts[-4:], "displayed_extension": final},
                )
            )
            clean_allowed = False

    if ext in C.EXECUTABLE_EXTENSIONS and magic_type not in {"pe", "elf", "macho", "java_class", "script"}:
        # e.g. .exe that is actually text or an archive; extension alone is still an executable indicator
        findings.append(
            positive_finding(
                category="file_static",
                severity=0.58,
                reliability=0.84,
                source_name=SOURCE_FILE_STATIC,
                title=f"Filename uses an executable/script extension (.{ext})",
                summary=f"The file extension .{ext} is associated with executable code or scripts. The content should be treated as untrusted code.",
                payload={"check": "executable_extension", "extension": ext, "magic_type": magic_type},
            )
        )
        clean_allowed = False

    # --- Extension vs content mismatch --------------------------------------
    if ext and magic_type not in {"empty", "unknown"}:
        expected = _MAGIC_EXPECTED_EXTENSIONS.get(magic_type)
        if expected is not None and ext not in expected:
            # OOXML subtype vs OOXML family is handled by the subtype-specific entries above.
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.50,
                    reliability=0.86,
                    source_name=SOURCE_FILE_STATIC,
                    title="File extension does not match the detected content type",
                    summary=f"The filename claims '.{ext}' but the content matches {magic_type} ({MAGIC_MIME.get(magic_type, 'unknown')}). Mismatched extensions are often used to disguise executable or HTML content.",
                    payload={"check": "extension_content_mismatch", "declared_extension": ext, "detected_type": magic_type},
                )
            )
            clean_allowed = False

    # --- Content-specific static analysis ------------------------------------
    if not data:
        add_gap("Empty file has no content to inspect", "The uploaded file is zero bytes, so no static indicators can be evaluated.", {"check": "empty_file", "size_bytes": 0})
        clean_allowed = False

    elif magic_type == "pdf":
        pdf_flags: dict[str, bool] = {}
        scanned = data
        for key, pattern, severity, title, desc in _PDF_PATTERNS:
            hit = bool(pattern.search(scanned))
            pdf_flags[key] = hit
            if hit:
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=severity,
                        reliability=0.85,
                        source_name=SOURCE_FILE_STATIC,
                        title=title,
                        summary=desc,
                        payload={"check": f"pdf_{key}", "pdf": True, "flag": key},
                    )
                )
        encrypted_pdf = bool(re.search(rb"/encrypt(?![a-z])", scanned, re.IGNORECASE))
        pdf_flags["encrypted"] = encrypted_pdf
        summary["pdf"] = pdf_flags
        if encrypted_pdf:
            summary["encrypted"] = True
            add_gap(
                "PDF is encrypted; content cannot be fully inspected",
                "The PDF declares encryption (/Encrypt). Object streams may be unreadable, so the file is reported as unanalyzable rather than clean.",
                {"check": "pdf_encrypted", "performed": False},
            )
            clean_allowed = False
        elif not any(pdf_flags.values()):
            clean_allowed = clean_allowed and not findings_positive(findings)
            clean_title = "PDF inspected statically with no active-content indicators"
            clean_summary = "The PDF was scanned for JavaScript, OpenAction, additional actions, Launch actions, embedded files and XFA/rich media; none were found. Dynamic rendering was not performed."
            clean_reliability = 0.78
            clean_payload = {"check": "pdf_static_clean", "pdf_flags": pdf_flags}

    elif magic_type == "ole":
        encrypted_ole = (
            "EncryptedPackage".encode("utf-16le") in data
            or "EncryptionInfo".encode("utf-16le") in data
        )
        macro_hits: list[str] = []
        for marker in _MACRO_UTF16_MARKERS:
            if marker in data:
                macro_hits.append(marker.decode("utf-16le", errors="ignore"))
        # Some producers store stream names as ASCII/UTF-8; keep it narrow to avoid false positives.
        if b"vbaProject.bin" in data or b"_VBA_PROJECT" in data:
            macro_hits.append("vbaProject")
        summary["ole"] = {"macro_indicators": sorted(set(macro_hits)), "encrypted_markers": encrypted_ole}
        if encrypted_ole:
            summary["encrypted"] = True
            add_gap(
                "OLE container appears to hold an encrypted Office document",
                "EncryptedPackage/EncryptionInfo markers were found. Encrypted Office content cannot be inspected statically and is not clean.",
                {"check": "ole_encrypted", "performed": False},
            )
            clean_allowed = False
        if macro_hits:
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.80,
                    reliability=0.88,
                    source_name=SOURCE_FILE_STATIC,
                    title="Legacy Office document contains VBA macro indicators",
                    summary="The OLE compound file contains VBA macro stream markers (for example VBA/_VBA_PROJECT). Macro code can run when the document is opened with macros enabled.",
                    payload={"check": "ole_vba_macro", "macro_indicators": sorted(set(macro_hits))},
                )
            )
            clean_allowed = False
        if ext in LEGACY_OFFICE_EXTENSIONS or ext in {"msi"}:
            if ext in {"doc", "xls", "ppt", "dot", "xlt", "pot"}:
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=0.42 if not macro_hits else 0.0,
                        reliability=0.82,
                        source_name=SOURCE_FILE_STATIC,
                        title=f"Legacy binary Office format (.{ext}) can contain macros",
                        summary=f"The legacy .{ext} format can embed VBA macros and OLE objects. Only enable macros or editing if the file is fully trusted.",
                        payload={"check": "legacy_office_format", "extension": ext},
                    )
                )
            elif ext == "msi":
                findings.append(
                    positive_finding(
                        category="file_static",
                        severity=0.68,
                        reliability=0.88,
                        source_name=SOURCE_FILE_STATIC,
                        title="Windows installer package detected",
                        summary="The OLE compound file has an MSI extension, indicating a Windows installer that can run arbitrary install actions.",
                        payload={"check": "msi_installer", "extension": ext},
                    )
                )
            else:
                macro_hits = macro_hits or []
            clean_allowed = clean_allowed and not macro_hits and ext == "msi"
        # OLE streams are not enumerated; without a parsed stream directory we do not claim clean.
        if not macro_hits and not encrypted_ole:
            add_gap(
                "Legacy OLE stream contents were not fully enumerated",
                "The file is an OLE compound document. Its streams were only pattern-scanned for VBA markers; full stream enumeration and embedded-object extraction require a dedicated parser or sandbox.",
                {"check": "ole_streams_not_enumerated", "performed": False},
            )
            clean_allowed = False
        if findings and any(f.payload.get("check") == "ole_vba_macro" for f in findings):
            # Drop the zero-severity placeholder legacy finding emitted only when macro found.
            findings[:] = [f for f in findings if not (f.payload.get("check") == "legacy_office_format" and f.severity == 0.0)]

    elif magic_type == "zip":
        summary["archive"], office_kind, archive_clean = _analyze_archive(data, ext, findings, blockers)
        for b_title, b_summary, b_payload, _ in blockers:
            gap_items.append((b_title, b_summary, b_payload or {}))
        summary["mime_guess"] = MAGIC_MIME.get(office_kind or "zip", "application/zip")
        summary["office_kind"] = office_kind
        clean_allowed = clean_allowed and archive_clean
        if archive_clean and not findings_positive(findings):
            clean_title = "Archive inspected statically with no risky entries detected"
            clean_summary = (
                "Entry names and bounded entry headers were inspected for executable/script content, path traversal, "
                "encryption, nested archives and archive-bomb indicators; none were found. Contents were not executed or extracted."
            )
            clean_reliability = 0.80
            clean_payload = {"check": "archive_static_clean", "entry_count": summary["archive"].get("entry_count", 0)}
        elif archive_clean:
            clean_allowed = False

    elif magic_type == "rtf":
        rtf_flags = {
            "objdata": bool(re.search(rb"\\objdata\b", data, re.IGNORECASE)),
            "objupdate": bool(re.search(rb"\\objupdate\b", data, re.IGNORECASE)),
            "objclass": bool(re.search(rb"\\objclass\b", data, re.IGNORECASE)),
            "objautlink": bool(re.search(rb"\\objautlink\b", data, re.IGNORECASE)),
            "objw": bool(re.search(rb"\\objw\b", data, re.IGNORECASE)),
            "object": bool(re.search(rb"\\object\b", data, re.IGNORECASE)),
        }
        summary["rtf"] = rtf_flags
        if any(rtf_flags.values()):
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.65,
                    reliability=0.85,
                    source_name=SOURCE_FILE_STATIC,
                    title="RTF document contains embedded object indicators",
                    summary="The RTF uses object/objdata/objupdate control words that can embed OLE objects or remote data; this is a common vector for malicious documents disguised as .doc or .rtf.",
                    payload={"check": "rtf_embedded_object", "rtf_flags": rtf_flags},
                )
            )
            clean_allowed = False
        else:
            clean_allowed = clean_allowed and not findings_positive(findings)
            clean_title = "RTF inspected statically with no embedded-object indicators"
            clean_summary = "The RTF was scanned for object, objdata, objupdate, objclass and objautlink control words; none were found."
            clean_reliability = 0.74
            clean_payload = {"check": "rtf_static_clean", "rtf_flags": rtf_flags}

    elif magic_type in {"html", "svg"}:
        low = data.lower()
        html_flags = {
            "script_tags": bool(re.search(rb"<script[\s>]", low)),
            "inline_handlers": bool(re.search(rb"\son[a-z]+\s*=", low)),
            "forms": bool(re.search(rb"<form[\s>]", low)),
            "password_inputs": bool(re.search(rb"<input[^>]+type\s*=\s*['\"]?password", low)),
            "iframes": bool(re.search(rb"<iframe[\s>]", low)),
            "meta_refresh": bool(re.search(rb"http-equiv\s*=\s*['\"]?refresh", low)),
            "external_links": bool(re.search(rb"(?:href|src|action)\s*=\s*['\"]?https?://", low)),
        }
        summary["html"] = html_flags
        if html_flags["password_inputs"] or html_flags["forms"]:
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.55 if html_flags["password_inputs"] else 0.40,
                    reliability=0.80,
                    source_name=SOURCE_FILE_STATIC,
                    title="HTML file contains a credential-entry form",
                    summary="The HTML includes forms or password inputs. HTML attachments that imitate login pages are a common phishing technique; the page was not rendered.",
                    payload={"check": "html_credential_form", "html_flags": html_flags},
                )
            )
            clean_allowed = False
        if html_flags["script_tags"] or html_flags["inline_handlers"]:
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.38,
                    reliability=0.74,
                    source_name=SOURCE_FILE_STATIC,
                    title="HTML file contains scripts or inline event handlers",
                    summary="Scripts and inline handlers in an attached HTML/SVG file can run in a browser, redirect the user or obfuscate content. The file was not rendered and no remote content was loaded.",
                    payload={"check": "html_script_content", "html_flags": html_flags},
                )
            )
            clean_allowed = False
        if html_flags["meta_refresh"] or html_flags["iframes"]:
            findings.append(
                positive_finding(
                    category="file_static",
                    severity=0.35,
                    reliability=0.74,
                    source_name=SOURCE_FILE_STATIC,
                    title="HTML file uses meta-refresh or iframes to redirect or embed content",
                    summary="Meta refresh or iframes can silently send the viewer to another page or load remote content. Nothing was fetched during analysis.",
                    payload={"check": "html_redirect_or_iframe", "html_flags": html_flags},
                )
            )
            clean_allowed = False
        if not any(v for k, v in html_flags.items() if k != "external_links"):
            clean_allowed = clean_allowed and not findings_positive(findings)
            clean_title = "HTML/SVG content inspected statically with no scripts or credential forms"
            clean_summary = "The markup was scanned for script tags, inline event handlers, forms, password inputs, iframes and meta refresh; none were found. The page was not rendered."
            clean_reliability = 0.72
            clean_payload = {"check": "html_static_clean", "html_flags": html_flags}

    elif magic_type in {"pe", "elf", "macho", "java_class"}:
        kind_label = {
            "pe": "Windows PE executable",
            "elf": "ELF executable/shared object",
            "macho": "Mach-O executable",
            "java_class": "Java class file",
        }[magic_type]
        findings.append(
            positive_finding(
                category="file_static",
                severity=0.55 if magic_type == "java_class" else 0.72,
                reliability=0.92,
                source_name=SOURCE_FILE_STATIC,
                title=f"Executable content detected by magic bytes ({magic_type.upper()})",
                summary=f"The file header identifies a {kind_label}. Executables can perform arbitrary actions when run and were not executed during analysis.",
                payload={"check": "executable_magic", "magic_type": magic_type, "detected_type": kind_label},
            )
        )
        clean_allowed = False
        summary["is_executable"] = True

    elif magic_type == "script":
        findings.append(
            positive_finding(
                category="file_static",
                severity=0.58,
                reliability=0.86,
                source_name=SOURCE_FILE_STATIC,
                title="Script file detected",
                summary="The file is a script or contains a script interpreter directive (for example #!). Scripts can run arbitrary commands when opened by the matching interpreter; they were not executed.",
                payload={"check": "script_file", "magic_type": magic_type, "extension": ext},
            )
        )
        clean_allowed = False

    elif magic_type in {"image_png", "image_jpeg", "image_gif", "image_webp", "image_bmp", "image_tiff", "image_ico"}:
        summary["mime_guess"] = MAGIC_MIME.get(magic_type, "application/octet-stream")
        clean_allowed = clean_allowed and not findings_positive(findings)
        clean_title = f"Image file header identified ({magic_type.replace('image_', '').upper()}); no static executable indicators"
        clean_summary = "The image header matches its magic bytes. Images were not decoded, OCRed or analyzed for steganography; metadata, embedded payloads and visual content remain unverified."
        clean_reliability = 0.65
        clean_payload = {"check": "image_static_clean", "magic_type": magic_type}

    elif magic_type in {"text"}:
        clean_allowed = clean_allowed and not findings_positive(findings)
        clean_title = "Plain-text file inspected with no executable or active-content indicators"
        clean_summary = "The file is plain text and has no executable/script extension. Content was not executed; review any links or instructions it contains before acting."
        clean_reliability = 0.65
        clean_payload = {"check": "text_static_clean", "magic_type": magic_type}

    elif magic_type == "xml":
        clean_allowed = clean_allowed and not findings_positive(findings)
        clean_title = "XML file inspected with no executable indicators in the header"
        clean_summary = "The file is XML text without an HTML/script classification. External entities or remote references were not resolved."
        clean_reliability = 0.62
        clean_payload = {"check": "xml_static_clean", "magic_type": magic_type}

    elif magic_type == "unknown":
        add_gap(
            "Unrecognized binary format; static inspection is limited",
            "The file does not match a known magic signature and was not executed. Content could still be malicious; use sandbox analysis before opening.",
            {"check": "unknown_binary", "performed": False},
        )
        clean_allowed = False

    # Macro-enabled extension for any Office-ish file not already covered by ZIP/OLE branch.
    if ext in STRICT_MACRO_EXTENSIONS and magic_type not in {"zip", "ole"} and not any(f.payload.get("check") == "macro_enabled_extension" for f in findings):
        findings.append(
            positive_finding(
                category="file_static",
                severity=0.48,
                reliability=0.82,
                source_name=SOURCE_FILE_STATIC,
                title=f"Macro-enabled Office file extension (.{ext})",
                summary=f"The file uses the macro-enabled extension .{ext}. Macro-capable documents require extra caution even when no macro part was detected in the bytes inspected.",
                payload={"check": "macro_enabled_extension", "extension": ext},
            )
        )
        clean_allowed = False

    # --- Assemble findings ----------------------------------------------------
    result_findings: list[Finding] = [f for f in findings if f.severity > 0.0 or f.payload.get("check") != "legacy_office_format"]

    if clean_allowed and not any(f.is_positive for f in result_findings) and not gap_items:
        if not clean_title:
            clean_title = "Static file checks found no risk indicators"
            clean_summary = "The file bytes were inspected statically and no risk indicators matched. Dynamic behavior was not tested."
            clean_payload = {"check": "file_static_clean", "magic_type": magic_type}
            clean_reliability = 0.70
        result_findings.append(
            clean_finding(
                category="file_static",
                reliability=clean_reliability,
                source_name=SOURCE_FILE_STATIC,
                title=clean_title,
                summary=clean_summary,
                payload=clean_payload,
            )
        )

    for title, summary_text, payload in gap_items:
        result_findings.append(
            gap_finding(
                category="file_static",
                reliability=0.90,
                source_name=SOURCE_FILE_GAP,
                title=title,
                summary=summary_text,
                payload=payload,
            )
        )

    # Unconditional coverage gaps: static-only analyzer, no reputation lookups.
    result_findings.append(
        gap_finding(
            category="sandbox_behavior",
            reliability=1.0,
            source_name=SOURCE_FILE_GAP,
            title="Sandbox detonation not run",
            summary="The file was never executed, opened or rendered. Dynamic behavior (network activity, process creation, persistence, dropped files) is unverified; static-only results cannot rule out harm.",
            payload={"check": "sandbox_detonation", "performed": False, "reason": "static_analysis_only"},
        )
    )
    result_findings.append(
        gap_finding(
            category="threat_intel",
            reliability=1.0,
            source_name=SOURCE_FILE_GAP,
            title="File-hash reputation lookups were not performed",
            summary="The static analyzer computed hashes locally but did not query threat-intelligence providers. Missing reputation data is not evidence that the file is clean.",
            payload={"check": "file_hash_reputation", "performed": False, "hashes_computed": ["sha256", "md5", "sha1"]},
        )
    )

    indicators: list[ExtractedIndicator] = [
        make_indicator("file_hash", sha256, f"sha256:{sha256}"),
        make_indicator("file_hash", md5, f"md5:{md5}"),
        make_indicator("file_hash", sha1, f"sha1:{sha1}"),
    ]

    summary.update(
        {
            "is_office": bool(office_kind),
            "is_archive": magic_type == "zip" or (ext in ARCHIVE_EXTENSIONS_LOCAL),
            "is_macro_enabled_extension": ext in C.MACRO_ENABLED_EXTENSIONS,
            "is_executable": bool(summary.get("is_executable")) or magic_type in {"pe", "elf", "macho", "java_class", "script"} or (ext in C.EXECUTABLE_EXTENSIONS),
        }
    )

    if len(data) > 5 * 1024 * 1024:
        warnings.append(f"Large file ({len(data)} bytes) analyzed within the {max_bytes}-byte static limit.")
    if summary.get("archive") and summary["archive"].get("inspection_truncated"):
        warnings.append(f"Archive inspection truncated: only the first {C.MAX_ARCHIVE_ENTRIES_INSPECTED} entries were inspected.")
    if summary.get("archive") and summary["archive"].get("read_budget_truncated"):
        warnings.append("Archive entry read budget was exhausted; some entries were inspected by name only.")
    if summary.get("encrypted"):
        warnings.append("File is encrypted or password-protected; contents were not fully inspected (not clean).")
    if not data:
        warnings.append("File is empty.")

    return DetectionResult(
        artifact_type="file",
        normalized_artifact=summary,
        findings=result_findings,
        extracted_indicators=dedupe_indicators(indicators),
        warnings=warnings,
        module_versions=dict(C.MODULE_VERSIONS),
    )


def findings_positive(findings: list[Finding]) -> bool:
    return any(f.is_positive and not f.is_clean_check and not f.is_coverage_gap for f in findings)


__all__ = ["FileSizeLimitError", "analyze_file"]
