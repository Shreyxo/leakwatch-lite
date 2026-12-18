"""Text cleaning, normalization, masking, and deduplication for LeakWatch Lite."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable


DEFAULT_LEET_MAP_PATH = Path("data/leet_map.json")

_EMAIL_RE = re.compile(r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_NON_WORD_RE = re.compile(r"[^a-z0-9@.\s]+")
_WHITESPACE_RE = re.compile(r"\s+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_LEET_TOKEN_RE = re.compile(r"[A-Za-z0-9$@]+")
_NUMERIC_TOKEN_RE = re.compile(r"\d+(?:[.,]\d+)*(?:[km])?")


def load_leet_map(path: str | Path = DEFAULT_LEET_MAP_PATH) -> dict[str, str]:
    """Load the leetspeak character mapping from a JSON file.

    Args:
        path: Path to a JSON object mapping source characters to replacements.

    Returns:
        A dictionary of character replacements. Returns an empty dictionary
        when the file is missing, unreadable, or not a JSON object.
    """
    try:
        with Path(path).open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return {}
    if not isinstance(data, dict):
        return {}
    return {str(key): str(value) for key, value in data.items()}


def normalize_text(text: Any, leet_map: dict[str, str] | None = None) -> str:
    """Normalize text for matching while preserving word boundaries.

    Lowercases the input, applies the supplied leetspeak mapping to word
    tokens, replaces punctuation/underscores with spaces, and collapses
    whitespace. Purely numeric tokens such as ``51k``, ``68k``, or ``2026`` are
    left intact so counts and dates survive normalization.

    Args:
        text: Original post or message text. Non-string values become ``""``.
        leet_map: Optional character mapping. Defaults to an empty mapping.

    Returns:
        Lowercase, leet-decoded, punctuation-separated text with single spaces.
    """
    if not isinstance(text, str):
        return ""
    translation = str.maketrans(leet_map) if leet_map else None

    def _translate(token_match: re.Match[str]) -> str:
        token = token_match.group(0)
        lowered_token = token.lower()
        if _NUMERIC_TOKEN_RE.fullmatch(lowered_token):
            return lowered_token
        return lowered_token.translate(translation) if translation else lowered_token

    lowered = _LEET_TOKEN_RE.sub(_translate, text)
    lowered = _NON_WORD_RE.sub(" ", lowered)
    return _WHITESPACE_RE.sub(" ", lowered).strip()


def compact_text(text: Any, leet_map: dict[str, str] | None = None) -> str:
    """Return a punctuation-free compact representation for fuzzy matching.

    Applies the same normalization as :func:`normalize_text` and removes
    spaces and dots so forms such as ``Z y l o P a y`` and ``zylopay.test``
    can be compared against brand tokens.

    Args:
        text: Original text.
        leet_map: Optional leetspeak mapping.

    Returns:
        A lowercase alphanumeric-only string (empty for non-string input).
    """
    normalized = normalize_text(text, leet_map)
    return _NON_ALNUM_RE.sub("", normalized)


def mask_emails(text: Any) -> str:
    """Mask email addresses in text while retaining domain context.

    The local part is shortened to its first character followed by ``***``
    while the domain remains visible so analysts can still identify the
    organisation involved in a leak.

    Args:
        text: Text that may contain email addresses.

    Returns:
        Text with every matched email replaced by a masked form, e.g.
        ``s.patil@mitrasec.test`` becomes ``s***@mitrasec.test``.
    """
    if not isinstance(text, str):
        return ""

    def _replace(match: re.Match[str]) -> str:
        local, domain = match.group(1), match.group(2)
        visible = local[0] if local else ""
        return f"{visible}***@{domain}"

    return _EMAIL_RE.sub(_replace, text)


def dedupe_key(text: Any, leet_map: dict[str, str] | None = None) -> str:
    """Build a canonical key used to detect duplicates and near-duplicates.

    Email addresses are masked before normalization so that sample local parts
    do not leak into dedupe keys or logs.

    Args:
        text: Original text.
        leet_map: Optional leetspeak mapping.

    Returns:
        Lowercase alphanumeric key with all separators removed, suitable for
        equality-based deduplication of case, punctuation, whitespace, and
        leetspeak variants.
    """
    return compact_text(mask_emails(text), leet_map)


def deduplicate_posts(
    posts: Iterable[dict[str, Any]],
    leet_map: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Remove exact and normalized duplicate posts while keeping the first.

    Duplicate detection uses a canonical key derived from normalized text, so
    case, whitespace, punctuation and leetspeak variants collapse together.
    The first occurrence is retained and later ones are reported separately.

    Args:
        posts: Iterable of post dictionaries.
        leet_map: Optional leetspeak mapping.

    Returns:
        A tuple ``(unique_posts, duplicate_records)``. Each duplicate record
        contains ``original_id``, ``duplicate_id``, ``dedupe_key`` and
        ``source``.
    """
    seen: dict[str, dict[str, Any]] = {}
    unique: list[dict[str, Any]] = []
    duplicates: list[dict[str, Any]] = []

    for post in posts:
        if not isinstance(post, dict):
            continue
        key_source = post.get("clean_text", post.get("text", ""))
        key = dedupe_key(mask_emails(key_source), leet_map)
        if not key:
            unique.append(post)
            continue
        if key in seen:
            duplicates.append(
                {
                    "original_id": seen[key].get("id")
                    or seen[key].get("msg_id"),
                    "duplicate_id": post.get("id") or post.get("msg_id"),
                    "dedupe_key": key,
                    "source": post.get("source"),
                }
            )
            continue
        seen[key] = post
        unique.append(post)

    return unique, duplicates


def clean_posts(
    posts: Iterable[dict[str, Any]],
    leet_map: dict[str, str] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Mask, normalize, and deduplicate a collection of posts.

    Email masking happens first so that no email local part can reach logs,
    output files, dedupe keys, or downstream matching. Normalization is then
    applied to the masked text.

    Args:
        posts: Raw post dictionaries with ``id``/``msg_id`` and ``text``.
        leet_map: Optional leetspeak mapping.

    Returns:
        A tuple ``(cleaned_posts, duplicate_records)``. Each cleaned post gains
        ``clean_text`` (normalized masked text), ``normalized_text`` (same
        value, kept for output clarity), ``compact_text``, ``masked_text``,
        and ``match_text`` fields. The public ``text`` field is replaced with
        the masked version.
    """
    prepared: list[dict[str, Any]] = []
    for post in posts:
        if not isinstance(post, dict):
            continue
        item = dict(post)
        raw = item.get("text", "")
        masked = mask_emails(raw)
        clean = normalize_text(masked, leet_map)
        item["clean_text"] = clean
        item["normalized_text"] = clean
        item["compact_text"] = compact_text(masked, leet_map)
        item["masked_text"] = masked
        item["match_text"] = clean
        item["text"] = masked
        prepared.append(item)

    return deduplicate_posts(prepared, leet_map)
