# SPDX-License-Identifier: Apache-2.0
"""Checkpoint compression compatibility across Python 3.11+ and 3.14+."""

from __future__ import annotations

import io
import zlib
from typing import Any

try:
    from compression import zstd as _stdlib_zstd  # Python 3.14+ stdlib
except ImportError:  # pragma: no cover - exercised on Python <3.14
    _stdlib_zstd = None

try:
    import zstandard as _zstandard  # Optional third-party zstd binding
except ImportError:
    _zstandard = None

_ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
_KVCZ_MAGIC = b"KVCZ\x01"
_SUPPORTED_PREFER = frozenset({"zstd", "zlib"})


def zstd_available() -> bool:
    """Return ``True`` when a zstd backend (stdlib or ``zstandard``) is importable.

    Returns:
        ``True`` if either Python 3.14+ ``compression.zstd`` or the optional
        ``zstandard`` package is available; otherwise ``False``.
    """
    return _stdlib_zstd is not None or _zstandard is not None


def active_checkpoint_codec() -> str:
    """Return the default codec name selected for new checkpoints.

    Returns:
        ``"zstd"`` when a zstd backend is available, otherwise ``"zlib"``.
    """
    return "zstd" if zstd_available() else "zlib"


def _compress_zstd(data: bytes) -> bytes | None:
    if _stdlib_zstd is not None:
        return bytes(_stdlib_zstd.compress(data))
    if _zstandard is not None:  # pragma: no cover - optional dependency path
        compressor: Any = _zstandard.ZstdCompressor()
        return bytes(compressor.compress(data))
    return None


def _decompress_zstd(blob: bytes) -> bytes:
    if _stdlib_zstd is not None:
        return bytes(_stdlib_zstd.decompress(blob))
    if _zstandard is not None:  # pragma: no cover - optional dependency path
        decompressor: Any = _zstandard.ZstdDecompressor()
        with decompressor.stream_reader(io.BytesIO(blob)) as reader:
            return bytes(reader.read())
    raise RuntimeError(
        "Encountered a zstd-compressed checkpoint, but neither Python 3.14+ "
        "'compression.zstd' nor the optional 'zstandard' package is available."
    )


def compress_checkpoint(data: bytes, *, prefer: str = "zstd") -> bytes:
    """Compress serialized checkpoint bytes using zstd or a tagged zlib envelope.

    When ``prefer="zstd"``, this uses Python 3.14+ ``compression.zstd`` first,
    falls back to the optional ``zstandard`` package when present, and otherwise
    emits a ``b"KVCZ\\x01" + zlib.compress(data)`` fallback frame.

    Args:
        data: Uncompressed UTF-8 checkpoint payload bytes.
        prefer: Preferred codec (``"zstd"`` or ``"zlib"``).

    Returns:
        Compressed checkpoint frame bytes.

    Raises:
        ValueError: If *prefer* is not a supported codec name.
    """
    if prefer not in _SUPPORTED_PREFER:
        raise ValueError(
            f"Unsupported checkpoint compression codec {prefer!r}; expected one of "
            f"{sorted(_SUPPORTED_PREFER)}"
        )
    raw = bytes(data)
    if prefer == "zstd":
        zstd_blob = _compress_zstd(raw)
        if zstd_blob is not None:
            return zstd_blob
    return _KVCZ_MAGIC + zlib.compress(raw)


def decompress_checkpoint(blob: bytes) -> bytes:
    """Decompress a checkpoint blob encoded as either zstd or a ``KVCZ`` zlib frame.

    Args:
        blob: Persisted checkpoint bytes from ``materialized_checkpoints.state_blob_zstd``.

    Returns:
        Decompressed UTF-8 checkpoint payload bytes.

    Raises:
        ValueError: If *blob* has unrecognized magic bytes or corrupt zlib framing.
        RuntimeError: If *blob* is a zstd frame and no zstd decoder is available.
    """
    raw = bytes(blob)
    if raw.startswith(_KVCZ_MAGIC):
        try:
            return zlib.decompress(raw[len(_KVCZ_MAGIC) :])
        except zlib.error as exc:
            raise ValueError(f"Corrupt KVCZ checkpoint payload: {exc}") from exc
    if raw.startswith(_ZSTD_MAGIC):
        return _decompress_zstd(raw)
    raise ValueError("Unsupported checkpoint compression format: unrecognized magic header")


__all__ = [
    "active_checkpoint_codec",
    "compress_checkpoint",
    "decompress_checkpoint",
    "zstd_available",
]
