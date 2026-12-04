# SPDX-License-Identifier: Apache-2.0
"""KVCS storage backend implementations and optional-dependency helpers."""

from __future__ import annotations

import importlib
from typing import Any

from kvcs_core.backends.sqlite import SqliteLedgerBackend


def require_optional_dependency(package: str, extra: str) -> Any:
    """Import an optional backend dependency or raise an actionable ``ImportError``.

    Args:
        package: Python import module name (e.g. ``"psycopg"`` or ``"duckdb"``).
        extra: Optional dependency extra name in ``pyproject.toml`` (e.g. ``"postgres"``).

    Returns:
        The imported module object.

    Raises:
        ImportError: If *package* is not installed in the active environment.
    """
    try:
        return importlib.import_module(package)
    except ImportError as exc:
        raise ImportError(
            f"Optional dependency {package!r} is required for this KVCS backend. "
            f"Install it with `pip install 'kvcs[{extra}]'` or `uv add {package}`."
        ) from exc


__all__ = [
    "SqliteLedgerBackend",
    "require_optional_dependency",
]
