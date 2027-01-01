"""Object storage abstraction: local filesystem (dev/test) and S3 (production).

Raw artifacts, exports and large tool outputs live outside the database. Keys are
opaque, server-generated strings; this module validates them so a key can never
escape the local storage root or inject S3 path segments.
"""

from __future__ import annotations

import asyncio
import re
import uuid
from abc import ABC, abstractmethod
from functools import lru_cache
from pathlib import Path
from typing import Any

from api.config import Settings, get_settings

_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/\-]{0,499}$")


def validate_key(key: str) -> str:
    """Validate an object key (relative, no traversal, no control characters)."""
    if not isinstance(key, str) or not key:
        raise ValueError("object key must be a non-empty string")
    cleaned = key.strip()
    if cleaned != key:
        raise ValueError("object key must not contain surrounding whitespace")
    if "\\" in cleaned or cleaned.startswith("/") or cleaned.startswith("."):
        raise ValueError("object key must be a relative POSIX-style path")
    if ".." in cleaned or "//" in cleaned or "\x00" in cleaned:
        raise ValueError("object key must not contain traversal or empty path segments")
    if not _KEY_RE.match(cleaned):
        raise ValueError("object key contains unsupported characters")
    return cleaned


def new_object_key(prefix: str, suffix: str = "") -> str:
    """Generate a collision-free, tenant-agnostic object key under ``prefix``."""
    clean_prefix = prefix.strip("/") or "objects"
    safe_suffix = ""
    if suffix:
        ext = re.sub(r"[^A-Za-z0-9.]", "", suffix)
        if ext:
            safe_suffix = ext if ext.startswith(".") else f".{ext}"
    return f"{clean_prefix}/{uuid.uuid4().hex}{safe_suffix}"


class ObjectStorage(ABC):
    """Async object storage interface (docs/10 §2.4)."""

    backend_name: str = "base"

    @abstractmethod
    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        """Store bytes under ``key`` and return the key."""

    @abstractmethod
    async def get_bytes(self, key: str) -> bytes:
        """Return stored bytes or raise ``FileNotFoundError`` / ``KeyError``."""

    @abstractmethod
    async def delete(self, key: str) -> None:
        """Delete an object; deleting a missing key is a no-op."""

    @abstractmethod
    async def exists(self, key: str) -> bool:
        """Return True when an object exists."""

    async def presigned_get_url(self, key: str, expires_seconds: int = 300) -> str | None:
        """Return a short-lived download URL when the backend supports it, else None."""
        return None


class LocalObjectStorage(ObjectStorage):
    """Local filesystem backend rooted at ``artifact_local_dir``."""

    backend_name = "local"

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)
        (self.root / ".gitignore").exists()  # no-op; directory is created eagerly

    def _path(self, key: str) -> Path:
        clean = validate_key(key)
        target = (self.root / clean).resolve()
        root = self.root.resolve()
        if root != target and root not in target.parents:
            raise ValueError("object key escapes the storage root")
        return target

    def _put_sync(self, key: str, data: bytes) -> str:
        target = self._path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
        tmp.write_bytes(data)
        tmp.replace(target)
        return validate_key(key)

    def _get_sync(self, key: str) -> bytes:
        target = self._path(key)
        if not target.is_file():
            raise FileNotFoundError(f"object not found: {key}")
        return target.read_bytes()

    def _delete_sync(self, key: str) -> None:
        target = self._path(key)
        try:
            target.unlink()
        except FileNotFoundError:
            return

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        return await asyncio.to_thread(self._put_sync, key, bytes(data))

    async def get_bytes(self, key: str) -> bytes:
        return await asyncio.to_thread(self._get_sync, key)

    async def delete(self, key: str) -> None:
        await asyncio.to_thread(self._delete_sync, key)

    async def exists(self, key: str) -> bool:
        target = self._path(key)
        return await asyncio.to_thread(target.is_file)

    async def presigned_get_url(self, key: str, expires_seconds: int = 300) -> str | None:
        return None


class S3ObjectStorage(ObjectStorage):
    """S3-compatible object storage via boto3 (calls run in a worker thread)."""

    backend_name = "s3"

    def __init__(self, settings: Settings) -> None:
        import boto3  # imported lazily so local/test installs do not need it

        if not settings.s3_bucket_artifacts:
            raise RuntimeError("S3_BUCKET_ARTIFACTS must be configured when STORAGE_BACKEND=s3")
        self.bucket = settings.s3_bucket_artifacts
        self.presign_ttl = max(30, min(int(settings.s3_presign_ttl_seconds or 300), 300))
        self._client = boto3.client(
            "s3",
            endpoint_url=settings.s3_endpoint_url or None,
            region_name=settings.s3_region or "us-east-1",
            aws_access_key_id=settings.s3_access_key_id or None,
            aws_secret_access_key=settings.s3_secret_access_key or None,
            config=None,
        )
        # boto3 only honours path-style when asked through Config; configure lazily.
        if settings.s3_force_path_style:
            from botocore.config import Config

            self._client = boto3.client(
                "s3",
                endpoint_url=settings.s3_endpoint_url or None,
                region_name=settings.s3_region or "us-east-1",
                aws_access_key_id=settings.s3_access_key_id or None,
                aws_secret_access_key=settings.s3_secret_access_key or None,
                config=Config(s3={"addressing_style": "path"}),
            )

    def _put_sync(self, key: str, data: bytes, content_type: str) -> str:
        self._client.put_object(Bucket=self.bucket, Key=key, Body=data, ContentType=content_type)
        return key

    def _get_sync(self, key: str) -> bytes:
        response = self._client.get_object(Bucket=self.bucket, Key=key)
        return response["Body"].read()

    def _delete_sync(self, key: str) -> None:
        self._client.delete_object(Bucket=self.bucket, Key=key)

    def _exists_sync(self, key: str) -> bool:
        from botocore.exceptions import ClientError

        try:
            self._client.head_object(Bucket=self.bucket, Key=key)
            return True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in {"404", "NoSuchKey", "NotFound"}:
                return False
            raise

    async def put_bytes(self, key: str, data: bytes, content_type: str = "application/octet-stream") -> str:
        clean = validate_key(key)
        return await asyncio.to_thread(self._put_sync, clean, bytes(data), content_type)

    async def get_bytes(self, key: str) -> bytes:
        clean = validate_key(key)
        return await asyncio.to_thread(self._get_sync, clean)

    async def delete(self, key: str) -> None:
        clean = validate_key(key)
        await asyncio.to_thread(self._delete_sync, clean)

    async def exists(self, key: str) -> bool:
        clean = validate_key(key)
        return await asyncio.to_thread(self._exists_sync, clean)

    async def presigned_get_url(self, key: str, expires_seconds: int = 300) -> str | None:
        clean = validate_key(key)
        ttl = max(30, min(int(expires_seconds or self.presign_ttl), self.presign_ttl))

        def _sign() -> str:
            return self._client.generate_presigned_url(
                "get_object",
                Params={"Bucket": self.bucket, "Key": clean},
                ExpiresIn=ttl,
            )

        return await asyncio.to_thread(_sign)


def _build_storage(settings: Settings) -> ObjectStorage:
    backend = (settings.storage_backend or "local").strip().lower()
    if backend == "local":
        return LocalObjectStorage(settings.artifact_dir_path)
    if backend == "s3":
        return S3ObjectStorage(settings)
    raise RuntimeError(f"Unsupported STORAGE_BACKEND={settings.storage_backend!r}; expected 'local' or 's3'.")


@lru_cache(maxsize=4)
def _cached_storage(cache_key: tuple[Any, ...]) -> ObjectStorage:
    return _build_storage(get_settings())


def get_object_storage() -> ObjectStorage:
    """Return the configured object storage backend (cached per configuration)."""
    settings = get_settings()
    backend = (settings.storage_backend or "local").strip().lower()
    if backend == "s3":
        key: tuple[Any, ...] = (
            "s3",
            settings.s3_endpoint_url,
            settings.s3_region,
            settings.s3_bucket_artifacts,
            settings.s3_force_path_style,
            settings.s3_access_key_id,
            str(settings.s3_secret_access_key),
        )
    else:
        key = ("local", str(settings.artifact_dir_path))
    return _cached_storage(key)


def reset_object_storage() -> None:
    _cached_storage.cache_clear()


__all__ = [
    "LocalObjectStorage",
    "ObjectStorage",
    "S3ObjectStorage",
    "get_object_storage",
    "new_object_key",
    "reset_object_storage",
    "validate_key",
]
