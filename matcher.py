"""Watchlist loading, company entity matching, and precision/recall evaluation."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import Any

from cleaner import compact_text, normalize_text

logger = logging.getLogger(__name__)

DEFAULT_WATCHLIST_PATH = "data/watchlist.json"
DEFAULT_LABELS_PATH = "data/labels_sample.json"

# Curated shorthand aliases observed in the practice dataset that are not
# listed verbatim in watchlist.json. They are still tied to the client's own
# brand/domain, so they are safe to treat as company evidence.
COMPANY_ALIASES: dict[str, list[str]] = {
    "mitrasec": ["mitra sec"],
}

# Phrases that look like a company token but are ordinary language in this
# domain and must be rejected when followed by the listed word.
PHRASE_EXCLUSIONS: dict[str, set[str]] = {
    "mitra trade": {"off"},
}


def load_watchlist(path: str | Path = DEFAULT_WATCHLIST_PATH) -> list[dict[str, Any]]:
    """Load client company definitions from the watchlist JSON file.

    Args:
        path: Path to ``watchlist.json``.

    Returns:
        A list of company dictionaries. Missing or invalid files produce an
        empty list so that the application can still run and report zero
        matches.

    Raises:
        json.JSONDecodeError: Caught internally and converted to an empty list.
    """
    try:
        with Path(path).open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError, OSError) as exc:
        logger.warning("Could not load watchlist %s: %s", path, exc)
        return []
    companies = data.get("companies", []) if isinstance(data, dict) else []
    return [item for item in companies if isinstance(item, dict)]


def load_labels(path: str | Path = DEFAULT_LABELS_PATH) -> list[dict[str, Any]]:
    """Load the sample ground-truth labels used for match evaluation.

    Args:
        path: Path to ``labels_sample.json``.

    Returns:
        A list of label dictionaries with ``post_id``, ``company`` and
        ``type`` keys, or an empty list when the file cannot be read.
    """
    try:
        with Path(path).open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError, OSError) as exc:
        logger.warning("Could not load labels %s: %s", path, exc)
        return []
    labels = data.get("labels", []) if isinstance(data, dict) else []
    return [item for item in labels if isinstance(item, dict)]


def _normalized_terms(values: list[Any], leet_map: dict[str, str] | None) -> list[str]:
    """Normalize a list of watchlist strings into compact match phrases.

    Args:
        values: Raw names, brand names, or app names.
        leet_map: Optional leetspeak mapping.

    Returns:
        Unique non-empty normalized strings in their original order.
    """
    terms: list[str] = []
    for value in values:
        if not isinstance(value, str):
            continue
        normalized = normalize_text(value, leet_map)
        if normalized and normalized not in terms:
            terms.append(normalized)
    return terms


def build_company_rules(
    companies: list[dict[str, Any]],
    leet_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Convert watchlist definitions into matching rules.

    The rules combine three evidence classes:

    * Domain evidence: raw domain strings such as ``zylopay.test`` and their
      leetspeak-normalized equivalents.
    * Phrase evidence: normalized company, brand, app, and curated alias
      phrases matched with word boundaries.
    * Compact evidence: single-token brand names such as ``zylopay`` matched
      against punctuation/space-free text, which catches ``zylo-pay`` and
      ``Z y l o P a y`` variants.

    Args:
        companies: Company dictionaries loaded from the watchlist.
        leet_map: Optional leetspeak mapping.

    Returns:
        A list of rule dictionaries containing ``id``, ``name``, ``domains``,
        ``phrases``, ``compact_terms`` and compiled regex helpers under
        ``phrase_patterns``.
    """
    rules: list[dict[str, Any]] = []
    for company in companies:
        company_id = str(company.get("id") or "").strip()
        name = str(company.get("name") or "").strip()
        if not company_id or not name:
            continue

        domains = [
            str(domain).strip().lower()
            for domain in company.get("domains", [])
            if isinstance(domain, str) and domain.strip()
        ]
        raw_terms = list(company.get("brand_names", []) or [])
        raw_terms += list(company.get("app_names", []) or [])
        raw_terms.append(name)
        phrases = _normalized_terms(raw_terms, leet_map)
        for alias in COMPANY_ALIASES.get(company_id, []):
            normalized_alias = normalize_text(alias, leet_map)
            if normalized_alias and normalized_alias not in phrases:
                phrases.append(normalized_alias)

        phrase_patterns: list[tuple[str, re.Pattern[str]]] = []
        compact_terms: list[str] = []
        for phrase in phrases:
            words = phrase.split()
            pattern = re.compile(
                r"(?<![a-z0-9])" + re.escape(phrase) + r"(?![a-z0-9])"
            )
            phrase_patterns.append((phrase, pattern))
            if len(words) == 1 and len(phrase) >= 6:
                compact = re.sub(r"[^a-z0-9]+", "", phrase)
                if compact and compact not in compact_terms:
                    compact_terms.append(compact)

        rules.append(
            {
                "id": company_id,
                "name": name,
                "domains": domains,
                "phrases": phrases,
                "phrase_patterns": phrase_patterns,
                "compact_terms": compact_terms,
            }
        )
    return rules


def _phrase_is_excluded(phrase: str, normalized: str, start: int, end: int) -> bool:
    """Check whether a phrase occurrence is a known false positive.

    For example, ``mitra trade-off`` normalizes to ``mitra trade off`` and
    would otherwise look like the ``Mitra Trade`` app. If the next token after
    the phrase belongs to the exclusion list, the occurrence is rejected.

    Args:
        phrase: Normalized phrase that was found.
        normalized: Full normalized text.
        start: Start offset of the phrase match.
        end: End offset of the phrase match.

    Returns:
        ``True`` when this occurrence should be ignored.
    """
    excluded_next = PHRASE_EXCLUSIONS.get(phrase)
    if not excluded_next:
        return False
    remainder = normalized[end:].lstrip()
    next_token = remainder.split(" ", 1)[0] if remainder else ""
    return next_token in excluded_next


def match_companies(
    text: str,
    rules: list[dict[str, Any]],
    leet_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Identify watchlist companies mentioned in one piece of text.

    Args:
        text: Text to inspect; email addresses should already be masked so
            local parts cannot trigger matching.
        rules: Rules produced by :func:`build_company_rules`.
        leet_map: Optional leetspeak mapping.

    Returns:
        A list of match dictionaries, one per detected company, each with
        ``company_id``, ``company_name`` and ``evidence`` (human-readable
        matched signals such as ``domain:zylopay.test`` or ``phrase:zylopay``).
    """
    if not isinstance(text, str) or not text:
        return []
    normalized = normalize_text(text, leet_map)
    compact = compact_text(text, leet_map)
    raw_lower = text.lower()
    matches: list[dict[str, Any]] = []

    for rule in rules:
        evidence: list[str] = []
        for domain in rule["domains"]:
            domain_pattern = re.compile(
                r"(?<![a-z0-9-])" + re.escape(domain) + r"(?![a-z0-9-])"
            )
            if domain_pattern.search(raw_lower) or domain in normalized:
                evidence.append(f"domain:{domain}")

        for phrase, pattern in rule["phrase_patterns"]:
            for found in pattern.finditer(normalized):
                if _phrase_is_excluded(phrase, normalized, found.start(), found.end()):
                    continue
                evidence.append(f"phrase:{phrase}")
                break

        for term in rule["compact_terms"]:
            if term and term in compact and not any(
                item.endswith(f":{term}") or item == f"phrase:{term}" for item in evidence
            ):
                evidence.append(f"compact:{term}")

        if evidence:
            matches.append(
                {
                    "company_id": rule["id"],
                    "company_name": rule["name"],
                    "evidence": evidence,
                }
            )

    return matches


def match_posts(
    posts: list[dict[str, Any]],
    rules: list[dict[str, Any]],
    leet_map: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    """Attach company matching results to each cleaned post.

    Args:
        posts: Cleaned posts from :func:`cleaner.clean_posts`.
        rules: Company matching rules.
        leet_map: Optional leetspeak mapping.

    Returns:
        New post dictionaries augmented with ``matched_companies`` (all
        matches with evidence), ``matched_company`` (primary company name or
        ``None``), ``matched_company_id``, and ``match_evidence`` for the
        primary match.
    """
    matched: list[dict[str, Any]] = []
    for post in posts:
        if not isinstance(post, dict):
            continue
        item = dict(post)
        text = item.get("match_text") or item.get("masked_text") or item.get("text", "")
        matches = match_companies(str(text), rules, leet_map)
        item["matched_companies"] = matches
        if matches:
            item["matched_company"] = matches[0]["company_name"]
            item["matched_company_id"] = matches[0]["company_id"]
            item["match_evidence"] = matches[0]["evidence"]
        else:
            item["matched_company"] = None
            item["matched_company_id"] = None
            item["match_evidence"] = []
        matched.append(item)
    return matched


def _safe_ratio(numerator: int, denominator: int) -> float:
    """Return a rounded ratio, using 0.0 when the denominator is zero.

    Args:
        numerator: Ratio numerator.
        denominator: Ratio denominator.

    Returns:
        Rounded float value between 0.0 and 1.0.
    """
    if denominator == 0:
        return 0.0
    return round(numerator / denominator, 4)


def evaluate_matches(
    matched_posts: list[dict[str, Any]],
    labels: list[dict[str, Any]],
) -> dict[str, Any]:
    """Evaluate company matching against the labeled sample.

    Positive class for the headline precision/recall metric is "post mentions
    any watchlist company". Per-company precision/recall and exact company-name
    accuracy are also reported.

    Args:
        matched_posts: Posts produced by :func:`match_posts`.
        labels: Ground-truth label dictionaries.

    Returns:
        A metrics dictionary with confusion counts, precision, recall, F1,
        accuracy, per-company metrics, mismatch details, and the number of
        labeled posts that were actually found in the predictions.
    """
    predictions = {
        str(post.get("id")): post.get("matched_company") for post in matched_posts
    }
    label_by_id = {
        str(label.get("post_id")): label.get("company")
        for label in labels
        if label.get("post_id")
    }

    tp = fp = fn = tn = 0
    exact_company_matches = 0
    company_mismatches: list[dict[str, Any]] = []
    evaluated = 0

    for post_id, expected in label_by_id.items():
        if post_id not in predictions:
            continue
        evaluated += 1
        predicted = predictions[post_id]
        gold_has_company = expected is not None
        pred_has_company = predicted is not None

        if gold_has_company and pred_has_company:
            tp += 1
            if predicted == expected:
                exact_company_matches += 1
            else:
                company_mismatches.append(
                    {"post_id": post_id, "expected": expected, "predicted": predicted}
                )
        elif pred_has_company and not gold_has_company:
            fp += 1
            company_mismatches.append(
                {"post_id": post_id, "expected": expected, "predicted": predicted}
            )
        elif not pred_has_company and gold_has_company:
            fn += 1
            company_mismatches.append(
                {"post_id": post_id, "expected": expected, "predicted": predicted}
            )
        else:
            tn += 1

    company_names = sorted({name for name in label_by_id.values() if name})
    per_company: dict[str, dict[str, Any]] = {}
    for company_name in company_names:
        c_tp = c_fp = c_fn = 0
        for post_id, expected in label_by_id.items():
            if post_id not in predictions:
                continue
            predicted = predictions[post_id]
            if expected == company_name and predicted == company_name:
                c_tp += 1
            elif expected != company_name and predicted == company_name:
                c_fp += 1
            elif expected == company_name and predicted != company_name:
                c_fn += 1
        precision = _safe_ratio(c_tp, c_tp + c_fp)
        recall = _safe_ratio(c_tp, c_tp + c_fn)
        f1 = (
            round(2 * precision * recall / (precision + recall), 4)
            if precision + recall
            else 0.0
        )
        per_company[company_name] = {
            "tp": c_tp,
            "fp": c_fp,
            "fn": c_fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    precision = _safe_ratio(tp, tp + fp)
    recall = _safe_ratio(tp, tp + fn)
    f1 = (
        round(2 * precision * recall / (precision + recall), 4)
        if precision + recall
        else 0.0
    )
    accuracy = _safe_ratio(tp + tn, evaluated)
    gold_positives = sum(1 for value in label_by_id.values() if value is not None)

    return {
        "evaluated_labeled_posts": evaluated,
        "label_count": len(label_by_id),
        "gold_positive_posts": gold_positives,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "accuracy": accuracy,
        "exact_company_matches": exact_company_matches,
        "exact_company_accuracy": _safe_ratio(exact_company_matches, gold_positives),
        "per_company": per_company,
        "mismatches": company_mismatches,
    }
