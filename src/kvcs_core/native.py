# SPDX-License-Identifier: Apache-2.0
"""Explicit opt-in to the optional Rust replay extension."""

from dataclasses import dataclass, field
from importlib import import_module


class NativeReplayUnavailableError(RuntimeError):
    """The optional native extension is not installed."""


class NativeReplayError(ValueError):
    """A native kernel rejection with a stable, content-free error code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class NativeProjection:
    """Canonical replay bytes, their SHA-256 digest, and the hidden operation count."""

    canonical_state: bytes = field(repr=False)
    state_hash: str
    hidden_operations: int


def replay_json(request: bytes) -> NativeProjection:
    """Replay a complete snapshot using the optional Rust kernel, without fallback.

    Args:
        request: Original versioned replay request as UTF-8 JSON bytes.

    Returns:
        The projection on the subset supported by the Rust kernel.

    Raises:
        NativeReplayUnavailableError: If the optional wheel is not installed.
        NativeReplayError: If the kernel rejects the request.
        TypeError: If the input is not bytes.
    """
    try:
        native = import_module("kvcs_native")
    except ModuleNotFoundError as exc:
        if exc.name != "kvcs_native":
            raise
        raise NativeReplayUnavailableError("Install the optional kvcs-native wheel") from None

    try:
        state, digest, hidden = native.replay_json(request)
    except native.ReplayError as exc:
        raise NativeReplayError(str(exc)) from None
    return NativeProjection(state, digest, hidden)
