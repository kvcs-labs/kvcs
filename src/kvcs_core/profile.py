# SPDX-License-Identifier: Apache-2.0
"""Domain profile contract for KVCS.

The kernel owns the state machine. A profile owns meaning: entity types, scope kinds,
mention categories, span syntax, mention identity, and horizon semantics. Profiles are
registered by the consuming application before a repository is opened.
"""

from __future__ import annotations

import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Protocol

from kvcs_core.ids import make_legacy_spine_mention_id, make_mention_id
from kvcs_core.models import SourceSpan


@dataclass(frozen=True, slots=True)
class Ontology:
    """Closed vocabulary a profile admits into a repository."""

    entity_types: frozenset[str]
    scope_kinds: frozenset[str]
    mention_kinds: frozenset[str]
    predicates: frozenset[str] | None = None
    default_entity_type: str | None = None
    default_scope_kind: str = "main"
    default_evidence_kind: str = "source"

    def allows_entity_type(self, value: str) -> bool:
        """Return True when *value* is an admitted entity type."""
        return value in self.entity_types

    def allows_scope_kind(self, value: str) -> bool:
        """Return True when *value* is an admitted scope kind."""
        return value in self.scope_kinds

    def allows_mention_kind(self, value: str) -> bool:
        """Return True when *value* is an admitted mention category."""
        return value in self.mention_kinds

    def allows_predicate(self, value: str) -> bool:
        """Return True when *value* is admitted; an open ontology admits everything."""
        return self.predicates is None or value in self.predicates


@dataclass(frozen=True, slots=True)
class Horizon:
    """Disclosure boundary used by a projection."""

    ordinal: int
    char_end: int | None = None

    def __post_init__(self) -> None:
        if self.ordinal < 0:
            raise ValueError("horizon ordinal must be non-negative")
        if self.char_end is not None and self.char_end < 0:
            raise ValueError("horizon char_end must be non-negative")


class HorizonPolicy(Protocol):
    """Profile-supplied ordering and visibility rules for disclosure horizons."""

    name: str

    def validate_commit(
        self,
        *,
        ordinal: int,
        char_end: int | None,
        parent_ordinal: int,
        parent_char_end: int | None,
    ) -> None:
        """Raise ``ValueError`` when a commit violates the horizon ordering."""

    def is_visible(
        self,
        *,
        commit_ordinal: int,
        commit_char_end: int | None,
        horizon: Horizon,
    ) -> bool:
        """Return True when a commit is inside *horizon*."""


@dataclass(frozen=True, slots=True)
class OrdinalHorizonPolicy:
    """Monotonic ordinal horizon used by the SQLite implementation."""

    name: str = "ordinal"

    def validate_commit(
        self,
        *,
        ordinal: int,
        char_end: int | None,
        parent_ordinal: int,
        parent_char_end: int | None,
    ) -> None:
        if ordinal < parent_ordinal:
            raise ValueError(f"Non-monotonic reveal_ordinal {ordinal} < parent {parent_ordinal}")
        if (
            ordinal == parent_ordinal
            and char_end is not None
            and parent_char_end is not None
            and char_end < parent_char_end
        ):
            raise ValueError(f"Non-monotonic reveal_char_end {char_end} < parent {parent_char_end}")

    def is_visible(
        self,
        *,
        commit_ordinal: int,
        commit_char_end: int | None,
        horizon: Horizon,
    ) -> bool:
        if commit_ordinal > horizon.ordinal:
            return False
        return not (
            horizon.char_end is not None
            and commit_char_end is not None
            and commit_char_end > horizon.char_end
        )


class AuthorityPolicy(Protocol):
    """Profile-supplied authority ranking for document versions."""

    name: str

    def rank(self, authority: str | None) -> int:
        """Return the precedence rank for an authority label."""

    def select(self, versions: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
        """Choose one visible version, or return ``None`` when none is admissible."""


DEFAULT_AUTHORITY_RANKS: Mapping[str, int] = MappingProxyType(
    {
        "draft": 0,
        "preprint": 1,
        "accepted": 2,
        "published": 3,
        "retracted": -1,
    }
)


@dataclass(frozen=True, slots=True)
class SimpleAuthorityPolicy:
    """Generic authority precedence with a deterministic tie-break.

    Higher rank wins. Ties are broken by the later ``effective_from`` date, then by the
    lexicographically greatest version label. Unknown authority labels rank at zero.
    """

    name: str = "simple"

    def rank(self, authority: str | None) -> int:
        """Return the generic authority rank."""
        return DEFAULT_AUTHORITY_RANKS.get(str(authority or "").strip().lower(), 0)

    def select(self, versions: Sequence[Mapping[str, Any]]) -> Mapping[str, Any] | None:
        """Select the highest-authority non-retracted version."""
        admissible = [version for version in versions if self.rank(version.get("authority")) >= 0]
        if not admissible:
            return None
        return max(
            admissible,
            key=lambda version: (
                self.rank(version.get("authority")),
                str(version.get("effective_from") or ""),
                str(version.get("version") or ""),
            ),
        )


class SpanPolicy(Protocol):
    """Profile-supplied evidence span syntax and mention identity derivation."""

    def parse(self, raw: Mapping[str, Any], *, default_doc_id: str) -> SourceSpan:
        """Normalize a raw span mapping into a kernel ``SourceSpan``."""

    def mention_id(self, span: SourceSpan, *, default_doc_id: str) -> str:
        """Derive the immutable mention ID for *span*."""

    def validate(self, span: SourceSpan) -> None:
        """Raise ``ValueError`` when *span* is malformed."""


@dataclass(frozen=True, slots=True)
class GenericSpanPolicy:
    """Generic document/block span policy.

    The canonical form is ``(doc_id, block_id, char_start, char_end, quote_sha256)``.
    Legacy narrative input with ``spine_index`` is normalized to
    ``block_id = "spine:<index>"`` and can retain historical mention IDs by setting
    ``legacy_spine_ids=True``.
    """

    legacy_spine_ids: bool = False

    def parse(self, raw: Mapping[str, Any], *, default_doc_id: str) -> SourceSpan:
        if not isinstance(raw, Mapping):
            raise ValueError("source span must be a mapping")
        locator = dict(raw.get("locator") or {})
        doc_id = str(raw.get("doc_id") or default_doc_id).strip()
        block_id = str(raw.get("block_id") or "").strip()
        if not block_id and "spine_index" in raw:
            spine = int(raw["spine_index"])
            block_id = f"spine:{spine}"
            locator.setdefault("spine_index", spine)
        if not block_id:
            raise ValueError("source span requires block_id or spine_index")
        if "char_start" not in raw or "char_end" not in raw:
            raise ValueError("source span requires char_start and char_end")
        char_start = int(raw["char_start"])
        char_end = int(raw["char_end"])
        quote_sha256 = str(raw.get("quote_sha256") or "").strip()
        quote = raw.get("quote")
        span = SourceSpan(
            doc_id=doc_id,
            block_id=block_id,
            char_start=char_start,
            char_end=char_end,
            quote_sha256=quote_sha256,
            quote=str(quote) if quote is not None else None,
            locator=locator,
        )
        self.validate(span)
        return span

    def mention_id(self, span: SourceSpan, *, default_doc_id: str) -> str:
        if self.legacy_spine_ids and "spine_index" in span.locator:
            return make_legacy_spine_mention_id(
                span.doc_id or default_doc_id,
                int(span.locator["spine_index"]),
                span.char_start,
                span.char_end,
            )
        return make_mention_id(span.doc_id, span.block_id, span.char_start, span.char_end)

    def validate(self, span: SourceSpan) -> None:
        if not span.doc_id:
            raise ValueError("source span doc_id must be non-empty")
        if not span.block_id:
            raise ValueError("source span block_id must be non-empty")
        if span.char_start < 0:
            raise ValueError("source span char_start must be non-negative")
        if span.char_end < span.char_start:
            raise ValueError("source span char_end must be >= char_start")
        if len(span.quote_sha256) != 64:
            raise ValueError("source span quote_sha256 must be a 64-character hex digest")


class SplitPolicy(Protocol):
    """Profile-supplied entity split propagation policy."""

    def apply(
        self,
        *,
        state: Any,
        source_id: str,
        new_id: str,
        scope_id: str,
        reassigned: set[str],
        payload: Mapping[str, Any],
        reveal_ordinal: int,
        commit_id: str,
    ) -> None:
        """Apply a split to the projected state."""


@dataclass(frozen=True, slots=True)
class GenericSplitPolicy:
    """Explicit-only split propagation.

    The generic policy creates the new entity, rebinds the listed mentions, and moves only
    assertions and names explicitly listed in the payload. It never infers propagation from
    names, quotes, vitals, or reveal ordinals; a domain profile supplies that behavior.
    """

    def apply(
        self,
        *,
        state: Any,
        source_id: str,
        new_id: str,
        scope_id: str,
        reassigned: set[str],
        payload: Mapping[str, Any],
        reveal_ordinal: int,
        commit_id: str,
    ) -> None:
        source = state.entities.get(source_id, {})
        if new_id not in state.entities:
            state.entities[new_id] = {
                "entity_id": new_id,
                "entity_type": payload.get("new_entity_type")
                or source.get("entity_type", "ENTITY"),
                "scope_id": scope_id,
                "canonical_name_id": payload.get("new_canonical_name_id"),
                "demoted_descriptor": False,
                "introduced_commit_id": commit_id,
                "first_reveal": reveal_ordinal,
                "split_from_entity_id": source_id,
            }
        for mention_id in sorted(reassigned):
            state.mention_bindings[mention_id] = {
                "mention_id": mention_id,
                "entity_id": new_id,
                "binding_status": "rebound",
                "commit_id": commit_id,
                "reveal_ordinal": reveal_ordinal,
            }
        for assertion_id in payload.get("reassign_assertion_ids", []):
            assertion = state.assertions.get(str(assertion_id))
            if assertion is None:
                continue
            if assertion.get("subject_id") == source_id:
                assertion["subject_id"] = new_id
            if assertion.get("object_ref") == source_id:
                assertion["object_ref"] = new_id
        for name_id in payload.get("reassign_name_ids", []):
            name = state.entity_names.get(str(name_id))
            if name is not None:
                name["entity_id"] = new_id


@dataclass(frozen=True, slots=True)
class Profile:
    """Complete domain contract supplied to a KVCS repository."""

    profile_id: str
    profile_version: str
    ontology: Ontology
    span_policy: SpanPolicy = field(default_factory=GenericSpanPolicy)
    horizon_policy: HorizonPolicy = field(default_factory=OrdinalHorizonPolicy)
    split_policy: SplitPolicy = field(default_factory=GenericSplitPolicy)
    authority_policy: AuthorityPolicy = field(default_factory=SimpleAuthorityPolicy)

    def __post_init__(self) -> None:
        if not self.profile_id:
            raise ValueError("profile_id must be non-empty")
        if not self.profile_version:
            raise ValueError("profile_version must be non-empty")

    def parse_span(self, raw: Mapping[str, Any], *, default_doc_id: str) -> SourceSpan:
        """Normalize a raw span using the profile span policy."""
        return self.span_policy.parse(raw, default_doc_id=default_doc_id)

    def mention_id(self, span: SourceSpan, *, default_doc_id: str) -> str:
        """Derive a mention ID using the profile span policy."""
        return self.span_policy.mention_id(span, default_doc_id=default_doc_id)

    def validate_span(self, span: SourceSpan) -> None:
        """Validate a normalized span using the profile span policy."""
        self.span_policy.validate(span)


GENERIC_PROFILE = Profile(
    profile_id="generic",
    profile_version="1",
    ontology=Ontology(
        entity_types=frozenset(
            {
                "ENTITY",
                "PERSON",
                "ORGANIZATION",
                "LOCATION",
                "OBJECT",
                "CONCEPT",
                "DOCUMENT",
                "EVENT",
                "RELATION",
            }
        ),
        scope_kinds=frozenset({"main", "doc", "ref", "hypothesis", "world"}),
        mention_kinds=frozenset({"name", "alias", "term", "citation", "pronoun"}),
        default_entity_type="ENTITY",
        default_scope_kind="main",
        default_evidence_kind="source",
    ),
)


class ProfileMismatchError(ValueError):
    """Raised when a repository is opened with an incompatible profile ID or version."""


def validate_profile_compatibility(
    stored_profile_id: str,
    stored_profile_version: str,
    profile: Profile,
    *,
    allow_version_upgrade: bool = False,
) -> None:
    """Validate that *profile* is compatible with recorded repository metadata.

    Args:
        stored_profile_id: Profile ID recorded in ``repo_meta``.
        stored_profile_version: Profile version recorded in ``repo_meta``.
        profile: Candidate profile supplied to open or project the repository.
        allow_version_upgrade: When ``True``, allow a matching ``profile_id`` with a
            different ``profile_version``.

    Raises:
        ProfileMismatchError: If ``profile_id`` differs, or if ``profile_version``
            differs and ``allow_version_upgrade`` is ``False``.
    """
    if stored_profile_id != profile.profile_id:
        raise ProfileMismatchError(
            f"Repository profile mismatch: stored {stored_profile_id!r} "
            f"(version {stored_profile_version!r}), got {profile.profile_id!r} "
            f"(version {profile.profile_version!r})"
        )
    if (
        stored_profile_version
        and stored_profile_version != profile.profile_version
        and not allow_version_upgrade
    ):
        raise ProfileMismatchError(
            f"Profile {profile.profile_id!r} version mismatch: repository stores "
            f"{stored_profile_version!r}, got {profile.profile_version!r}"
        )


class ProfileRegistry:
    """Thread-safe, isolated registry mapping ``profile_id`` to ``Profile`` instances."""

    def __init__(self, *, include_generic: bool = True) -> None:
        """Initialize an isolated profile registry.

        Args:
            include_generic: When ``True`` (default), seed the registry with
                :data:`GENERIC_PROFILE`.
        """
        self._lock = threading.RLock()
        self._profiles: dict[str, Profile] = {}
        if include_generic:
            self._profiles[GENERIC_PROFILE.profile_id] = GENERIC_PROFILE

    def register(self, profile: Profile, *, replace: bool = False) -> Profile:
        """Register *profile* in this registry.

        Args:
            profile: Domain profile contract to register.
            replace: When ``True``, overwrite an existing entry with the same
                ``profile_id`` even if it differs.

        Returns:
            The registered :class:`Profile`.

        Raises:
            ValueError: If ``profile_id`` is already registered with a different
                profile and ``replace`` is ``False``.
        """
        with self._lock:
            existing = self._profiles.get(profile.profile_id)
            if existing is not None and existing != profile and not replace:
                raise ValueError(f"profile_id {profile.profile_id!r} is already registered")
            self._profiles[profile.profile_id] = profile
            return profile

    def get(
        self,
        profile_id: str,
        *,
        expected_version: str | None = None,
    ) -> Profile:
        """Resolve a registered profile or fail closed.

        Args:
            profile_id: Registered profile identifier to resolve.
            expected_version: Optional expected ``profile_version``; when provided and
                different from the registered profile, raises
                :class:`ProfileMismatchError`.

        Returns:
            The matching :class:`Profile`.

        Raises:
            ValueError: If ``profile_id`` is not registered.
            ProfileMismatchError: If ``expected_version`` does not match.
        """
        with self._lock:
            try:
                profile = self._profiles[profile_id]
            except KeyError as exc:
                raise ValueError(
                    f"Unknown KVCS profile {profile_id!r}; register it before opening "
                    "the repository"
                ) from exc
        if expected_version is not None and profile.profile_version != expected_version:
            raise ProfileMismatchError(
                f"Profile {profile_id!r} version mismatch: expected "
                f"{expected_version!r}, found {profile.profile_version!r}"
            )
        return profile

    def has(self, profile_id: str) -> bool:
        """Return ``True`` when *profile_id* is registered."""
        with self._lock:
            return profile_id in self._profiles

    def profile_ids(self) -> tuple[str, ...]:
        """Return registered profile IDs in stable sorted order."""
        with self._lock:
            return tuple(sorted(self._profiles))

    def clone(self) -> ProfileRegistry:
        """Return an isolated shallow copy of this registry."""
        with self._lock:
            cloned = ProfileRegistry(include_generic=False)
            cloned._profiles = dict(self._profiles)
            return cloned


DEFAULT_REGISTRY = ProfileRegistry()


def register_profile(profile: Profile, *, replace: bool = False) -> Profile:
    """Register a profile in :data:`DEFAULT_REGISTRY` so repositories can reopen by ID.

    Args:
        profile: Domain profile contract to register.
        replace: When ``True``, replace an existing entry with the same ``profile_id``.

    Returns:
        The registered :class:`Profile`.
    """
    return DEFAULT_REGISTRY.register(profile, replace=replace)


def get_profile(
    profile_id: str,
    *,
    expected_version: str | None = None,
) -> Profile:
    """Resolve a profile from :data:`DEFAULT_REGISTRY` or fail closed.

    Args:
        profile_id: Registered profile identifier.
        expected_version: Optional expected ``profile_version``.

    Returns:
        The matching :class:`Profile`.
    """
    return DEFAULT_REGISTRY.get(profile_id, expected_version=expected_version)


def registered_profile_ids() -> tuple[str, ...]:
    """Return registered profile IDs from :data:`DEFAULT_REGISTRY` in stable order."""
    return DEFAULT_REGISTRY.profile_ids()
