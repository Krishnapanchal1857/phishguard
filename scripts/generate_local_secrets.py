#!/usr/bin/env python3
"""Generate local-only secrets for PhishGuard AI development.

Stdlib only (Python 3.12+). Two modes:

  python scripts/generate_local_secrets.py
      Print freshly generated KEY=value pairs to stdout so you can paste them
      into a local .env file. Nothing is written to disk.

  python scripts/generate_local_secrets.py --write-env [--path .env]
      Create a new .env from .env.example (or --template) with generated
      values filled in. Refuses to overwrite an existing file, writes with
      exclusive-create and restricts permissions where the OS allows it.

These values are for LOCAL DEVELOPMENT ONLY. Never reuse them in a deployed
environment, never commit the resulting .env file, and never paste the output
into an issue, chat, or log. Deployed environments must use a managed secret
manager (see infrastructure/cloud/README.md).

The JWT signing key pair is Ed25519 (EdDSA), derived with a small pure-Python
RFC 8032 implementation that is checked against the RFC test vector on every
run. The private/public keys are emitted base64(PEM), matching
AUTH_JWT_PRIVATE_KEY_B64 / AUTH_JWT_PUBLIC_KEY_B64 in .env.example.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import secrets
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TEMPLATE = REPO_ROOT / ".env.example"
DEFAULT_ENV_PATH = REPO_ROOT / ".env"

# Keys appended to the generated .env when the template does not define them.
EXTRA_ENV_KEYS = ("REDIS_PASSWORD",)


# --------------------------------------------------------------------------
# Ed25519 public-key derivation (RFC 8032 section 5.1.5, pure Python)
# --------------------------------------------------------------------------

_P = 2**255 - 19
_D = (-121665 * pow(121666, _P - 2, _P)) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = 4 * pow(5, _P - 2, _P) % _P
_BX = _xrecover(_BY)
_BASE = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)


def _edwards_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    dd = z1 * 2 * z2 % _P
    e = b - a
    f = dd - c
    g = dd + c
    h = b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _edwards_double(p: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, _t1 = p
    a = x1 * x1 % _P
    b = y1 * y1 % _P
    c = 2 * z1 * z1 % _P
    h = (a + b) % _P
    xy = (x1 + y1) * (x1 + y1) % _P
    e = (h - xy) % _P
    g = (a - b) % _P
    f = (c + g) % _P
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _scalarmult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    result = (0, 1, 1, 0)
    addend = point
    while scalar > 0:
        if scalar & 1:
            result = _edwards_add(result, addend)
        addend = _edwards_double(addend)
        scalar >>= 1
    return result


def ed25519_public_from_seed(seed: bytes) -> bytes:
    """Return the 32-byte Ed25519 public key for a 32-byte seed."""
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    digest = hashlib.sha512(seed).digest()
    scalar = int.from_bytes(digest[:32], "little")
    scalar &= (1 << 254) - 8
    scalar |= 1 << 254
    x, y, z, _t = _scalarmult(_BASE, scalar)
    z_inv = pow(z, _P - 2, _P)
    x = x * z_inv % _P
    y = y * z_inv % _P
    encoded = y | ((x & 1) << 255)
    return encoded.to_bytes(32, "little")


def _self_check() -> None:
    """RFC 8032 test vector 1: fail loudly rather than emit a broken key."""
    seed = bytes.fromhex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
    expected = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    actual = ed25519_public_from_seed(seed).hex()
    if actual != expected:
        raise RuntimeError("Ed25519 self-check failed; refusing to generate JWT keys")


def _pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def generate_ed25519_jwt_keypair_b64() -> tuple[str, str]:
    """Return (private_key_b64, public_key_b64) as base64-encoded PEM text."""
    _self_check()
    seed = secrets.token_bytes(32)
    public = ed25519_public_from_seed(seed)
    # RFC 8410 DER prefixes: PKCS#8 PrivateKeyInfo / SubjectPublicKeyInfo.
    private_der = bytes.fromhex("302e020100300506032b657004220420") + seed
    public_der = bytes.fromhex("302a300506032b6570032100") + public
    private_pem = _pem("PRIVATE KEY", private_der)
    public_pem = _pem("PUBLIC KEY", public_der)
    return (
        base64.b64encode(private_pem.encode("ascii")).decode("ascii"),
        base64.b64encode(public_pem.encode("ascii")).decode("ascii"),
    )


# --------------------------------------------------------------------------
# Secret generation
# --------------------------------------------------------------------------


def generate_values() -> dict[str, str]:
    """Generate every local secret. All values are URL-safe where interpolated."""
    private_b64, public_b64 = generate_ed25519_jwt_keypair_b64()
    return {
        "POSTGRES_PASSWORD": secrets.token_hex(24),
        "REDIS_PASSWORD": secrets.token_hex(24),
        "S3_ACCESS_KEY_ID": "pgminio" + secrets.token_hex(6),
        "S3_SECRET_ACCESS_KEY": secrets.token_hex(24),
        "AUTH_JWT_PRIVATE_KEY_B64": private_b64,
        "AUTH_JWT_PUBLIC_KEY_B64": public_b64,
        "API_KEY_HASH_PEPPER": secrets.token_hex(32),
        "PASSWORD_PEPPER": secrets.token_hex(32),
        "MFA_ENCRYPTION_KEY": base64.b64encode(secrets.token_bytes(32)).decode("ascii"),
        "INTERNAL_SERVICE_TOKEN": secrets.token_hex(32),
    }


# Keys mounted into the generated .env. When printing to stdout we print
# KEY=value lines verbatim; long values are fine for copy/paste.
def render_env(template_text: str | None, values: dict[str, str]) -> str:
    remaining = dict(values)
    out: list[str] = []
    if template_text is not None:
        for raw_line in template_text.splitlines():
            stripped = raw_line.strip()
            if stripped and not stripped.startswith("#") and "=" in raw_line:
                key = raw_line.split("=", 1)[0].strip()
                if key in remaining:
                    out.append(f"{key}={remaining.pop(key)}")
                    continue
            out.append(raw_line)
    if remaining:
        if out and out[-1].strip():
            out.append("")
        out.append("# --- Added by scripts/generate_local_secrets.py (local development only) ---")
        for key in EXTRA_ENV_KEYS:
            if key in remaining:
                out.append(f"{key}={remaining.pop(key)}")
        for key in sorted(remaining):
            out.append(f"{key}={remaining.pop(key)}")
    return "\n".join(out) + "\n"


def write_env_file(path: Path, content: str) -> None:
    """Create a new env file without ever overwriting an existing one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(content)
    except BaseException:
        # Best-effort cleanup of the partially written file we just created.
        try:
            path.unlink()
        except OSError:
            pass
        raise
    try:
        os.chmod(path, 0o600)
    except OSError:
        # Windows: chmod only toggles the read-only bit. The file is still
        # protected by the user profile ACL and by .gitignore.
        pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate local-only PhishGuard AI secrets (never commit the output).",
    )
    parser.add_argument(
        "--write-env",
        action="store_true",
        help="Create a new .env populated from .env.example. Refuses to overwrite an existing file.",
    )
    parser.add_argument(
        "--path",
        type=Path,
        default=DEFAULT_ENV_PATH,
        help="Destination for --write-env (default: <repo>/.env).",
    )
    parser.add_argument(
        "--template",
        type=Path,
        default=DEFAULT_TEMPLATE,
        help="Env template used with --write-env (default: <repo>/.env.example).",
    )
    args = parser.parse_args(argv)

    values = generate_values()

    if not args.write_env:
        print("# PhishGuard AI local secrets - LOCAL DEVELOPMENT ONLY")
        print("# Paste into .env, keep private, never commit or reuse in a deployed environment.")
        for key, value in values.items():
            print(f"{key}={value}")
        return 0

    if args.path.exists():
        print(
            f"Refusing to overwrite existing file: {args.path}. "
            "Delete it yourself if you intend to regenerate local secrets (this invalidates "
            "sessions, API keys and encrypted MFA secrets created with the old values).",
            file=sys.stderr,
        )
        return 3

    template_text: str | None = None
    if args.template.exists():
        template_text = args.template.read_text(encoding="utf-8")
    else:
        print(
            f"Template not found at {args.template}; writing only generated keys.",
            file=sys.stderr,
        )

    content = render_env(template_text, values)
    try:
        write_env_file(args.path, content)
    except FileExistsError:
        print(f"Refusing to overwrite existing file: {args.path}", file=sys.stderr)
        return 3
    except OSError as exc:
        print(f"Could not write {args.path}: {exc}", file=sys.stderr)
        return 1

    print(f"Wrote {args.path} with freshly generated local secrets (values not shown).")
    print("Keys set: " + ", ".join(sorted(values)))
    if template_text is None:
        print(
            "NOTE: no template was used; review the file and add the non-secret application "
            "settings you need from .env.example.",
            file=sys.stderr,
        )
    print("Keep this file private. It is listed in .gitignore; never commit it.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
