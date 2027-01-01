#!/usr/bin/env python3
"""Scan repository text files for accidentally committed secrets.

Stdlib only (Python 3.12+). Intended for local use and CI:

  python scripts/verify_no_secrets.py
  python scripts/verify_no_secrets.py backend frontend infrastructure
  python scripts/verify_no_secrets.py --staged     # scan files staged in git

What it does
  * Walks the given paths (default: repository root), skipping VCS metadata,
    virtualenvs, node_modules, build output and other generated directories.
  * Flags high-confidence credential shapes (provider API keys, private key
    blocks, JWTs) and literal credential assignments in config/script files.
  * Flags sensitive file types (*.pem, *.key, *.p12, *.pfx) checked into the
    tree, other than examples.
  * Ignores documentation/examples/tests for the generic assignment rule and
    allows obvious placeholder values (example, placeholder, test, dummy, ...).

What it does NOT do
  * It is not a replacement for platform secret scanning or gitleaks-class
    tools. It cannot detect novel or low-entropy secrets, secrets split across
    lines, or secrets committed and later deleted from history.
  * Local `.env` files (gitignored) are skipped unless --include-local-env.

Exit codes: 0 = no findings, 1 = findings, 2 = usage/path error.
Findings print a masked preview only, never the full matched value.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "env",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    ".next",
    ".turbo",
    "dist",
    "build",
    "coverage",
    "coverage.xml",
    "htmlcov",
    "playwright-report",
    "test-results",
    "site-packages",
    ".idea",
    ".vscode",
    ".cache",
    ".docker-data",
    "volumes",
    "tmp",
}

SKIP_FILE_NAMES = {
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "Cargo.lock",
    "composer.lock",
}

SKIP_SUFFIXES = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".webp",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".7z",
    ".woff",
    ".woff2",
    ".ttf",
    ".otf",
    ".eot",
    ".mp3",
    ".mp4",
    ".webm",
    ".wav",
    ".onnx",
    ".pt",
    ".pth",
    ".safetensors",
    ".pkl",
    ".joblib",
    ".bin",
    ".sqlite",
    ".sqlite3",
    ".db",
    ".exe",
    ".dll",
    ".so",
    ".dylib",
    ".pyc",
    ".pyo",
    ".class",
    ".jar",
    ".wasm",
}

# Directories whose contents are fixtures/examples and exempt from the
# generic "literal credential assignment" rule (high-confidence token shapes
# are still checked everywhere except example files).
EXAMPLE_DIR_NAMES = {"docs", "examples", "fixtures", "tests", "__tests__", "test", "e2e"}

PLACEHOLDER_MARKERS = (
    "example",
    "placeholder",
    "changeme",
    "change-me",
    "change_me",
    "replace",
    "your-",
    "your_",
    "dummy",
    "fake",
    "sample",
    "not-a-secret",
    "notasecret",
    "redacted",
    "unset",
    "todo",
    "xxxx",
    "test",
    "local-dev",
    "dev-only",
    "<",
    ">",
    "${",
    "{{",
)

TOKEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private-key-block", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
    ("phishguard-api-key", re.compile(r"\bpgk_[A-Za-z0-9]{2,}_[A-Za-z0-9_-]{16,}\b")),
    (
        "openai-style-key",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{32,}\b"),
    ),
    ("aws-access-key-id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "github-token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{30,}\b"),
    ),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("gitlab-token", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b")),
    ("stripe-live-key", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]

CONFIG_ASSIGNMENT = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|"
    r"client[_-]?secret|auth[_-]?token|private[_-]?key|pepper|service[_-]?token)\b"
    r"[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9_+/=.@!-]{16,})[\"']?"
)

CONFIG_SUFFIXES = {
    ".env",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".properties",
    ".tf",
    ".tfvars",
    ".ps1",
    ".sh",
    ".bash",
    ".zsh",
    ".bat",
    ".cmd",
    ".xml",
    ".env",
}

SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"}


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    rule: str
    preview: str


def is_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def mask(value: str) -> str:
    cleaned = value.strip().strip("\"'")
    if len(cleaned) <= 8:
        return cleaned[:2] + "..."
    return f"{cleaned[:4]}...{cleaned[-2:]} (len {len(cleaned)})"


def is_example_file(name: str) -> bool:
    lowered = name.lower()
    return (
        lowered.endswith((".example", ".sample", ".template", ".dist"))
        or lowered in {".env.example", ".env.sample"}
    )


def is_example_path(rel_parts: tuple[str, ...]) -> bool:
    return any(part.lower() in EXAMPLE_DIR_NAMES for part in rel_parts[:-1])


def should_skip_dir(name: str) -> bool:
    return name in SKIP_DIRS or name.endswith(".egg-info")


def should_skip_file(name: str, include_local_env: bool) -> bool:
    lowered = name.lower()
    if name in SKIP_FILE_NAMES:
        return True
    if Path(name).suffix.lower() in SKIP_SUFFIXES:
        return True
    # Local env files are gitignored and expected to hold local-only secrets.
    if (lowered == ".env" or lowered.startswith(".env.")) and not lowered.endswith(".example"):
        return not include_local_env
    return False


def iter_files(roots: list[Path], include_local_env: bool):
    for root in roots:
        if root.is_file():
            yield root
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if not should_skip_dir(d))
            for filename in sorted(filenames):
                if should_skip_file(filename, include_local_env):
                    continue
                yield Path(dirpath) / filename


def read_text(path: Path) -> str | None:
    try:
        if path.stat().st_size > 2_000_000:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:8192]:
        return None
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        try:
            return data.decode("utf-8", errors="ignore")
        except Exception:
            return None


def scan_file(path: Path, root: Path) -> list[Finding]:
    findings: list[Finding] = []
    try:
        rel = path.resolve().relative_to(root.resolve())
    except ValueError:
        rel = path
    rel_str = rel.as_posix()
    parts = rel.parts
    name = path.name
    lowered = name.lower()

    if is_example_file(name):
        return findings

    if lowered == ".env" or lowered.startswith(".env."):
        # Only reached when --include-local-env is set.
        text = read_text(path)
        if text:
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped or stripped.startswith("#") or "=" not in stripped:
                    continue
                key, value = stripped.split("=", 1)
                value = value.strip().strip("\"'")
                if len(value) >= 12 and not is_placeholder(value) and not value.startswith("$"):
                    findings.append(
                        Finding(rel_str, lineno, "env-literal-value", f"{key.strip()}={mask(value)}")
                    )
        return findings

    if path.suffix.lower() in SENSITIVE_SUFFIXES:
        findings.append(Finding(rel_str, 0, "sensitive-file", f"{name} (move secrets to a secret manager)"))
        return findings

    text = read_text(path)
    if text is None:
        return findings

    for lineno, line in enumerate(text.splitlines(), start=1):
        for rule, pattern in TOKEN_PATTERNS:
            for match in pattern.finditer(line):
                value = match.group(0)
                if is_placeholder(value):
                    continue
                # Allow explicit scanner pragmas on the same line.
                if "secret-scan: allow" in line or "pragma: allowlist secret" in line:
                    continue
                findings.append(Finding(rel_str, lineno, rule, mask(value)))

    in_config = path.suffix.lower() in CONFIG_SUFFIXES or name.startswith(".env")
    if in_config and not is_example_path(parts):
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "secret-scan: allow" in line or "pragma: allowlist secret" in line:
                continue
            for match in CONFIG_ASSIGNMENT.finditer(line):
                key, value = match.group(1), match.group(2)
                if is_placeholder(value):
                    continue
                # Skip values that are clearly interpolations or code.
                if any(ch in value for ch in "(){}"):
                    continue
                findings.append(
                    Finding(rel_str, lineno, "literal-credential-assignment", f"{key}={mask(value)}")
                )

    return findings


def staged_files() -> list[Path] | None:
    try:
        result = subprocess.run(
            ["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR", "-z"],
            cwd=REPO_ROOT,
            capture_output=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError) as exc:
        print(f"Could not list staged files via git: {exc}", file=sys.stderr)
        return None
    names = [n for n in result.stdout.decode("utf-8", errors="ignore").split("\0") if n]
    return [REPO_ROOT / n for n in names if (REPO_ROOT / n).is_file()]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan repository files for accidentally committed secrets.")
    parser.add_argument("paths", nargs="*", type=Path, help="Files or directories to scan (default: repo root).")
    parser.add_argument("--staged", action="store_true", help="Scan only files staged in git.")
    parser.add_argument(
        "--include-local-env",
        action="store_true",
        help="Also scan local .env files (normally gitignored and skipped).",
    )
    parser.add_argument("--quiet", action="store_true", help="Only print findings and the summary line.")
    args = parser.parse_args(argv)

    if args.staged and args.paths:
        parser.error("--staged cannot be combined with explicit paths")

    if args.staged:
        files = staged_files()
        if files is None:
            return 2
    else:
        roots = [p.resolve() for p in args.paths] if args.paths else [REPO_ROOT]
        missing = [str(p) for p in roots if not p.exists()]
        if missing:
            print("Path(s) not found: " + ", ".join(missing), file=sys.stderr)
            return 2
        files = list(iter_files(roots, args.include_local_env))

    findings: list[Finding] = []
    scanned = 0
    for path in files:
        if should_skip_file(path.name, args.include_local_env) and not args.staged:
            continue
        # For --staged, still honour binary/lockfile skipping.
        if args.staged and (
            path.name in SKIP_FILE_NAMES or path.suffix.lower() in SKIP_SUFFIXES
        ):
            continue
        scanned += 1
        findings.extend(scan_file(path, REPO_ROOT))

    # De-duplicate identical path/line/rule hits.
    seen: set[tuple[str, int, str]] = set()
    unique: list[Finding] = []
    for finding in findings:
        key = (finding.path, finding.line, finding.rule)
        if key not in seen:
            seen.add(key)
            unique.append(finding)

    if unique:
        print(f"Potential secret(s) found ({len(unique)}):")
        for finding in sorted(unique, key=lambda f: (f.path, f.line, f.rule)):
            location = f"{finding.path}:{finding.line}" if finding.line else finding.path
            print(f"  {location}: [{finding.rule}] {finding.preview}")
        print(
            "If any finding is a real credential: revoke/rotate it now, purge it from git history, "
            "and follow infrastructure/observability/runbooks/key-rotation.md.",
            file=sys.stderr,
        )
        return 1

    if not args.quiet:
        print(f"No secrets detected in {scanned} scanned file(s).")
        print(
            "Note: heuristic scan only; local .env files and ignored directories were skipped, "
            "and git history was not scanned."
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
