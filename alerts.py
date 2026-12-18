"""Threat classification, severity scoring, explanations, and alert generation."""

from __future__ import annotations

import logging
import re
from typing import Any

from cleaner import normalize_text

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}

BASE_SCORES = {
    "phishing": 65,
    "fake app": 65,
    "credential leak": 65,
    "data sale": 60,
    "other": 35,
}

# Ordered classifier rules: the first category with any matching indicator wins.
# Phishing precedes fake apps because a cloned login page may mention an app
# update lure, and credential leaks precede data sales because a logs pack can
# also mention accounts/rows.
THREAT_PATTERNS: list[tuple[str, list[tuple[str, str]]]] = [
    (
        "phishing",
        [
            (r"\bphishing\b", "phishing kit/kit sale"),
            (r"\blookalike\b", "lookalike domain"),
            (r"\bsms template\b", "SMS phishing template"),
            (r"\blogin page clone\b", "login page clone"),
            (r"\bpage clone\b", "page clone"),
            (r"\botp grabber\b", "OTP grabber"),
            (r"\bclone\b", "cloned page"),
            (r"\bpage with telegram bot\b", "phishing page with Telegram bot"),
            (r"\btelegram bot for logs\b", "Telegram bot collecting logs"),
        ],
    ),
    (
        "fake app",
        [
            (r"\bmod apk\b", "modded APK"),
            (r"\bapk\b", "APK sideload"),
            (r"\bmodded\b", "modded app"),
            (r"\boutside play store\b", "distribution outside Play Store"),
            (r"\bnot on play store\b", "not on Play Store"),
            (r"\bupdate outside\b", "update outside Play Store"),
            (r"\bplay store\b", "Play Store evasion"),
        ],
    ),
    (
        "credential leak",
        [
            (r"\bstealer logs?\b", "stealer logs"),
            (r"\blogs pack\b", "logs pack"),
            (r"\bdumped creds\b", "dumped credentials"),
            (r"\bdumped credentials\b", "dumped credentials"),
            (r"\bsaved passwords\b", "saved passwords"),
            (r"\bstaff logins\b", "staff logins"),
            (r"\bfree combo\b", "free combo list"),
            (r"\bcombo\b", "combo list"),
            (r"\bcreds\b", "credentials"),
            (r"\blogins\b", "login credentials"),
            (r"\bpasswords?\b", "passwords"),
        ],
    ),
    (
        "data sale",
        [
            (r"\bdatabase\b", "database sale"),
            (r"\bfull db\b", "full database"),
            (r"\bfresh db\b", "fresh database"),
            (r"\bdb of\b", "database of users"),
            (r"\buser export\b", "user export"),
            (r"\bcustomer dump\b", "customer dump"),
            (r"\bdump for sale\b", "dump for sale"),
            (r"\brecords\b", "record volume"),
            (r"\brows\b", "row volume"),
            (r"\bwts\b", "WTS sale listing"),
        ],
    ),
    (
        "other",
        [
            (r"\binsider\b", "insider access request"),
            (r"\brdp\b", "RDP access request"),
            (r"\baccess\b", "access request"),
            (r"\bbreach\b", "breach mention"),
            (r"\binternal panel\b", "internal panel"),
            (r"\bpaying well\b", "payment offer"),
            (r"\bnetwork\b", "office network"),
        ],
    ),
]

_VOLUME_K_RE = re.compile(r"(\d+(?:\.\d+)?)\s*k\b")
_VOLUME_COUNT_RE = re.compile(
    r"(\d[\d,]*).{0,40}?\b(?:lines|rows|records|accounts|logins|machines|users)\b"
)


def _find_pattern_labels(
    normalized: str, patterns: list[tuple[str, str]]
) -> list[str]:
    """Return human-readable labels for every regex that matches text.

    Args:
        normalized: Lowercased, leetspeak-decoded text.
        patterns: List of ``(regex, label)`` pairs.

    Returns:
        Unique labels in pattern order for all matches.
    """
    labels: list[str] = []
    for pattern, label in patterns:
        if re.search(pattern, normalized) and label not in labels:
            labels.append(label)
    return labels


def classify_threat_type(text: str) -> tuple[str, list[str]]:
    """Classify a matched post into a threat category.

    Categories are evaluated in this order: ``phishing``, ``fake app``,
    ``credential leak``, ``data sale``, then ``other`` as the fallback.

    Args:
        text: Normalized post text (leet-decoded lowercase).

    Returns:
        A tuple ``(threat_type, indicators)`` where ``indicators`` are the
        human-readable matched rule labels.
    """
    normalized = normalize_text(text) if text else ""
    for threat_type, patterns in THREAT_PATTERNS:
        labels = _find_pattern_labels(normalized, patterns)
        if labels:
            return threat_type, labels
    return "other", []


def parse_volume(text: str) -> int:
    """Extract the largest numeric volume mentioned in normalized text.

    Supports compact thousands such as ``68k lines`` and explicit counts such
    as ``74 staff logins`` or ``72 machines``.

    Args:
        text: Normalized post text.

    Returns:
        The largest parsed integer volume, or ``0`` when none is found.
    """
    if not isinstance(text, str):
        return 0
    values: list[int] = []
    for match in _VOLUME_K_RE.finditer(text):
        try:
            values.append(int(float(match.group(1)) * 1000))
        except ValueError:
            continue
    for match in _VOLUME_COUNT_RE.finditer(text):
        digits = match.group(1).replace(",", "")
        if digits.isdigit():
            values.append(int(digits))
    return max(values) if values else 0


def assign_severity(
    threat_type: str,
    normalized_text: str,
    masked_text: str | None = None,
    volume: int | None = None,
) -> tuple[str, int, list[str]]:
    """Assign a rule-based severity and score to a classified threat.

    Scoring starts from ``BASE_SCORES[threat_type]`` and adds transparent
    modifiers for credential sensitivity, scale, lures, and commercial intent.
    Scores are capped at 100. Thresholds: Critical >= 100, High >= 70,
    Medium >= 45, Low < 45.

    Args:
        threat_type: Classification returned by :func:`classify_threat_type`.
        normalized_text: Leet-decoded lowercase post text.
        masked_text: Email-masked original text, used to detect sample email
            addresses without exposing local parts.
        volume: Optional pre-parsed volume; computed from text when omitted.

    Returns:
        A tuple ``(severity, score, factors)`` with a list of human-readable
        scoring factors.
    """
    normalized = normalized_text or ""
    masked = masked_text or ""
    if volume is None:
        volume = parse_volume(masked) or parse_volume(normalized)
    score = BASE_SCORES.get(threat_type, BASE_SCORES["other"])
    factors = [f"Base score for {threat_type}: {score}"]

    def add(points: int, reason: str) -> None:
        nonlocal score
        score += points
        factors.append(f"+{points} {reason}")

    if threat_type == "phishing":
        if any(
            term in normalized
            for term in (
                "phishing",
                "lookalike",
                "sms template",
                "clone",
                "otp grabber",
                "telegram bot",
            )
        ):
            add(10, "phishing lure indicators present")
        if re.search(r"\botp\b", normalized):
            add(25, "OTP harvesting capability mentioned")
    elif threat_type == "fake app":
        if any(
            term in normalized
            for term in ("apk", "modded", "play store", "update outside")
        ):
            add(10, "unofficial app distribution indicators present")
        if re.search(r"\botp\b", normalized):
            add(25, "OTP interception capability mentioned")
    elif threat_type == "credential leak":
        if any(
            term in normalized
            for term in (
                "stealer",
                "creds",
                "login",
                "accounts",
                "password",
                "combo",
                "logs pack",
            )
        ):
            add(10, "credential material mentioned")
        if re.search(r"\badmin\b", normalized):
            add(25, "admin-level access mentioned")
        elif re.search(r"\bpasswords?\b", normalized):
            add(15, "saved passwords exposed")
        if volume >= 50:
            add(10, f"large credential volume (approximately {volume})")
    elif threat_type == "data sale":
        if any(
            term in normalized
            for term in (
                "database",
                "db",
                "dump",
                "export",
                "records",
                "rows",
                "csv",
                "lines",
            )
        ):
            add(10, "bulk data artifact mentioned")
        sensitive = any(
            term in normalized
            for term in (
                "pan",
                "phone",
                "address",
                "email",
                "kyc",
                "aadhaar",
                "name",
            )
        )
        if sensitive or "@" in masked:
            add(10, "personal or sensitive fields referenced")
        if volume >= 10000:
            add(10, f"bulk volume at or above 10,000 (approximately {volume})")
        if volume >= 50000:
            add(10, f"bulk volume at or above 50,000 (approximately {volume})")
        if any(
            term in normalized
            for term in ("sale", "selling", "wts", "buyers", "price")
        ):
            add(5, "commercial sale intent")
        if "leaked" in normalized:
            add(5, "leaked data referenced")
    else:
        if any(
            term in normalized
            for term in (
                "insider",
                "rdp",
                "access",
                "breach",
                "internal panel",
                "paying well",
                "network",
            )
        ):
            add(10, "access or breach context present")

    score = min(score, 100)
    if score >= 100:
        severity = "Critical"
    elif score >= 70:
        severity = "High"
    elif score >= 45:
        severity = "Medium"
    else:
        severity = "Low"
    return severity, score, factors


def recommended_actions(
    threat_type: str, severity: str, company_name: str
) -> list[str]:
    """Generate rule-based recommended response actions for an alert.

    Args:
        threat_type: Threat category.
        severity: Assigned severity label.
        company_name: Client company name used in action text.

    Returns:
        A list of short recommended action strings tailored to the category.
    """
    actions_by_type = {
        "phishing": [
            f"Block and report the lookalike domain or cloned page targeting {company_name}.",
            "Request takedown from the registrar/hosting provider and SMS gateway where applicable.",
            "Warn customers that KYC/account messages must be verified only through official channels.",
            "Monitor for stolen credentials and OTP fraud attempts.",
        ],
        "fake app": [
            f"Report the unofficial APK to app stores, hosting providers, and Google Play Protect.",
            f"Publish a customer advisory warning against sideloading the fake {company_name} app.",
            "Analyse the APK for OTP interception, overlay, or credential-harvesting behaviour.",
            "Check for signs that employees or customers installed the modified app.",
        ],
        "credential leak": [
            f"Force password resets and invalidate active sessions for affected {company_name} accounts.",
            "Require or verify multi-factor authentication on staff, admin, and customer accounts.",
            "Review authentication logs for credential stuffing, anomalous logins, and admin activity.",
            "Preserve evidence and notify the incident response and legal teams.",
        ],
        "data sale": [
            f"Open an incident response case for the alleged {company_name} data sale.",
            "Validate the sample and estimate the scope of exposed records without redistributing data.",
            "Coordinate takedown of the sale listing through platform and legal channels.",
            "Assess breach-notification obligations and monitor for further dumps.",
        ],
        "other": [
            f"Assess the credibility and intent of the mention involving {company_name}.",
            "Monitor the channel, infrastructure, and related accounts for follow-up activity.",
            "Brief the security team and consider a threat-intelligence follow-up.",
        ],
    }
    actions = list(actions_by_type.get(threat_type, actions_by_type["other"]))
    if severity == "Critical":
        actions.insert(0, "Escalate immediately to the incident response lead and affected stakeholders.")
    elif severity == "High":
        actions.insert(0, "Escalate to the security lead for same-day triage.")
    elif severity == "Medium":
        actions.insert(0, "Queue for analyst triage and track for escalation triggers.")
    else:
        actions.append("Record for periodic review and correlation with other alerts.")
    return actions


def build_explanation(
    post: dict[str, Any],
    threat_type: str,
    severity: str,
    score: int,
    indicators: list[str],
    factors: list[str],
    volume: int,
) -> str:
    """Build a concise human-readable explanation for an alert.

    Args:
        post: Matched post dictionary.
        threat_type: Classified threat category.
        severity: Assigned severity.
        score: Numeric severity score.
        indicators: Matched classification indicators.
        factors: Severity scoring factors.
        volume: Parsed volume estimate.

    Returns:
        A single explanatory paragraph referencing the company, evidence,
        threat indicators, severity score, and volume estimate.
    """
    company = post.get("matched_company") or "the watchlisted company"
    evidence = ", ".join(post.get("match_evidence") or []) or "company match"
    indicator_text = ", ".join(indicators) if indicators else "no specific indicators"
    factor_text = "; ".join(factors)
    volume_text = f"{volume:,}" if volume else "not stated"
    return (
        f"{post.get('id', 'unknown')} mentions {company} "
        f"(company evidence: {evidence}). Rule-based classification: {threat_type}; "
        f"matched indicators: {indicator_text}. Severity: {severity} "
        f"(score {score}/100; factors: {factor_text}). Estimated volume: {volume_text}."
    )


def build_alert(post: dict[str, Any]) -> dict[str, Any] | None:
    """Create one alert dictionary from a matched post.

    Args:
        post: Post augmented by :func:`matcher.match_posts`. Posts without a
            ``matched_company`` are ignored.

    Returns:
        An alert dictionary containing threat type, severity, explanation,
        recommended actions, evidence, and masked post text; or ``None`` when
        the post is not matched to a watchlisted company.
    """
    if not isinstance(post, dict) or not post.get("matched_company"):
        return None

    normalized = post.get("match_text") or post.get("normalized_text") or ""
    masked = post.get("masked_text") or post.get("text") or ""
    threat_type, indicators = classify_threat_type(normalized)
    volume = parse_volume(masked) or parse_volume(normalized)
    severity, score, factors = assign_severity(
        threat_type, normalized, masked, volume
    )
    company_name = str(post.get("matched_company"))
    explanation = build_explanation(
        post, threat_type, severity, score, indicators, factors, volume
    )
    alert_id = f"ALERT-{post.get('id') or post.get('msg_id') or 'unknown'}"
    return {
        "alert_id": alert_id,
        "post_id": post.get("id") or post.get("msg_id"),
        "source": post.get("source"),
        "date": post.get("date"),
        "channel": post.get("channel", ""),
        "author": post.get("author", ""),
        "company_id": post.get("matched_company_id"),
        "company_name": company_name,
        "matched_evidence": post.get("match_evidence", []),
        "threat_type": threat_type,
        "severity": severity,
        "severity_score": score,
        "severity_factors": factors,
        "indicators": indicators,
        "volume_estimate": volume,
        "explanation": explanation,
        "recommended_actions": recommended_actions(
            threat_type, severity, company_name
        ),
        "masked_text": masked,
    }


def generate_alerts(matched_posts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Generate sorted alerts for every company-matched post.

    Args:
        matched_posts: Posts returned by :func:`matcher.match_posts`.

    Returns:
        Alerts sorted by severity (Critical first), score descending, then
        post id ascending.
    """
    alerts: list[dict[str, Any]] = []
    for post in matched_posts:
        alert = build_alert(post)
        if alert is not None:
            alerts.append(alert)
    alerts.sort(
        key=lambda item: (
            -SEVERITY_RANK.get(item["severity"], 0),
            -int(item["severity_score"]),
            str(item["post_id"]),
        )
    )
    return alerts


def summarize_alerts(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    """Summarize alert counts by severity, threat type, and company.

    Args:
        alerts: Generated alert dictionaries.

    Returns:
        A dictionary with ``total_alerts``, ``by_severity``, ``by_type``, and
        ``by_company`` count mappings.
    """
    summary: dict[str, Any] = {
        "total_alerts": len(alerts),
        "by_severity": {},
        "by_type": {},
        "by_company": {},
    }
    for alert in alerts:
        for key, field in (
            ("by_severity", "severity"),
            ("by_type", "threat_type"),
            ("by_company", "company_name"),
        ):
            value = str(alert.get(field) or "unknown")
            summary[key][value] = summary[key].get(value, 0) + 1
    return summary


def _safe_ratio(numerator: int, denominator: int) -> float:
    """Return a rounded ratio or 0.0 when the denominator is zero.

    Args:
        numerator: Ratio numerator.
        denominator: Ratio denominator.

    Returns:
        Rounded float between 0.0 and 1.0.
    """
    if denominator == 0:
        return 0.0
    return round(numerator / denominator, 4)


def evaluate_threat_types(
    alerts: list[dict[str, Any]], labels: list[dict[str, Any]]
) -> dict[str, Any]:
    """Evaluate threat-type classification against the labeled sample.

    Only labeled posts with a non-null ``type`` are evaluated. Per-type
    precision, recall, and F1 are computed one-vs-rest over those posts.

    Args:
        alerts: Generated alerts.
        labels: Ground-truth label dictionaries.

    Returns:
        A metrics dictionary with accuracy, per-type metrics, confusion
        details, and mismatches.
    """
    alert_by_id = {
        str(alert.get("post_id")): alert.get("threat_type") for alert in alerts
    }
    gold = {
        str(label.get("post_id")): label.get("type")
        for label in labels
        if label.get("post_id") and label.get("type")
    }
    correct = 0
    evaluated = 0
    mismatches: list[dict[str, Any]] = []
    types = sorted(set(gold.values()))

    for post_id, expected in gold.items():
        if post_id not in alert_by_id:
            predicted = None
        else:
            predicted = alert_by_id[post_id]
        evaluated += 1
        if predicted == expected:
            correct += 1
        else:
            mismatches.append(
                {"post_id": post_id, "expected": expected, "predicted": predicted}
            )

    per_type: dict[str, dict[str, Any]] = {}
    for threat_type in types:
        tp = fp = fn = 0
        for post_id, expected in gold.items():
            predicted = alert_by_id.get(post_id)
            if expected == threat_type and predicted == threat_type:
                tp += 1
            elif expected != threat_type and predicted == threat_type:
                fp += 1
            elif expected == threat_type and predicted != threat_type:
                fn += 1
        precision = _safe_ratio(tp, tp + fp)
        recall = _safe_ratio(tp, tp + fn)
        f1 = (
            round(2 * precision * recall / (precision + recall), 4)
            if precision + recall
            else 0.0
        )
        per_type[threat_type] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": precision,
            "recall": recall,
            "f1": f1,
        }

    return {
        "evaluated_labeled_posts": evaluated,
        "correct": correct,
        "accuracy": _safe_ratio(correct, evaluated),
        "per_type": per_type,
        "mismatches": mismatches,
    }
