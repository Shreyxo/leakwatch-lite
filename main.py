"""LeakWatch Lite end-to-end pipeline orchestration and reporting."""

from __future__ import annotations

import argparse
import html
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from alerts import (
    evaluate_threat_types,
    generate_alerts,
    summarize_alerts,
)
from cleaner import clean_posts, load_leet_map, mask_emails
from matcher import (
    build_company_rules,
    evaluate_matches,
    load_labels,
    load_watchlist,
    match_posts,
)
from scraper import (
    is_http_url,
    load_telegram_messages,
    scrape_forum,
)

LOGGER = logging.getLogger("leakwatch")
PROJECT_ROOT = Path(__file__).resolve().parent
DEFAULT_LEET_MAP = PROJECT_ROOT / "data" / "leet_map.json"
DEFAULT_TELEGRAM = PROJECT_ROOT / "data" / "telegram_messages.json"
DEFAULT_WATCHLIST = PROJECT_ROOT / "data" / "watchlist.json"
DEFAULT_LABELS = PROJECT_ROOT / "data" / "labels_sample.json"
DEFAULT_FORUM_BASE_DIR = PROJECT_ROOT / "data" / "mock_forum"
DEFAULT_OUTPUT_DIR = PROJECT_ROOT / "output"
DEFAULT_LOG_FILE = PROJECT_ROOT / "logs" / "leakwatch.log"



def configure_logging(log_file: str | Path = DEFAULT_LOG_FILE) -> Path:
    """Configure file and console logging for the pipeline.

    Args:
        log_file: Destination log file path. Parent directories are created.

    Returns:
        The resolved log file path.
    """
    log_path = Path(log_file)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    root_logger = logging.getLogger()
    root_logger.setLevel(logging.INFO)

    for handler in list(root_logger.handlers):
        if getattr(handler, "_leakwatch_handler", False):
            root_logger.removeHandler(handler)

    formatter = logging.Formatter(
        "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
    )
    file_handler = logging.FileHandler(log_path, encoding="utf-8")
    file_handler.setFormatter(formatter)
    file_handler._leakwatch_handler = True  # type: ignore[attr-defined]
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(formatter)
    stream_handler._leakwatch_handler = True  # type: ignore[attr-defined]
    root_logger.addHandler(file_handler)
    root_logger.addHandler(stream_handler)
    return log_path


def write_json(path: str | Path, data: Any) -> str:
    """Serialize data to a UTF-8 JSON file with indentation.

    Args:
        path: Output file path. Parent directories are created.
        data: JSON-serializable data.

    Returns:
        The string path that was written.
    """
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    return str(output_path)


def _escape_html(value: Any) -> str:
    """Mask email addresses and HTML-escape a value for the static report.

    Args:
        value: Any value to render. ``None`` becomes an empty string.

    Returns:
        HTML-safe text with email local parts masked.
    """
    text = "" if value is None else str(value)
    return html.escape(mask_emails(text), quote=True)


def write_html_report(
    path: str | Path,
    summary: dict[str, Any],
    alerts: list[dict[str, Any]],
) -> str:
    """Write a self-contained static HTML dashboard for a pipeline run.

    The report contains no JavaScript, external stylesheets, or remote assets.
    All dynamic values are email-masked and HTML-escaped before rendering, so
    the page can be opened offline and shared without exposing raw addresses.

    Args:
        path: Destination ``.html`` file. Parent directories are created.
        summary: Pipeline summary dictionary (counts, metrics, configuration).
        alerts: Generated alert dictionaries, typically sorted by severity.

    Returns:
        The string path that was written.
    """
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    summary = summary if isinstance(summary, dict) else {}
    collection = summary.get("collection", {}) or {}
    cleaning = summary.get("cleaning", {}) or {}
    matching = summary.get("matching", {}) or {}
    metrics = matching.get("metrics", {}) or {}
    alert_summary = summary.get("alerts", {}) or {}
    type_metrics = summary.get("threat_type_metrics", {}) or {}
    by_severity = alert_summary.get("by_severity", {}) or {}
    by_type = alert_summary.get("by_type", {}) or {}
    by_company = alert_summary.get("by_company", {}) or {}
    alert_items = [item for item in alerts if isinstance(item, dict)]

    def count(value: Any) -> int:
        try:
            return int(value)
        except (TypeError, ValueError):
            return 0

    def ratio(value: Any) -> str:
        try:
            return f"{float(value):.4f}"
        except (TypeError, ValueError):
            return "0.0000"

    severity_order = ["Critical", "High", "Medium", "Low"]
    severity_colors = {
        "Critical": "critical",
        "High": "high",
        "Medium": "medium",
        "Low": "low",
    }
    max_severity = max((count(by_severity.get(name, 0)) for name in severity_order), default=0) or 1
    severity_bars = "".join(
        (
            f'<div class="bar-row"><span class="bar-label">{_escape_html(name)}</span>'
            f'<span class="bar-track"><span class="bar-fill {severity_colors[name]}" '
            f'style="width:{count(by_severity.get(name, 0)) / max_severity * 100:.1f}%"></span></span>'
            f'<span class="bar-count">{count(by_severity.get(name, 0))}</span></div>'
        )
        for name in severity_order
    )

    type_items = sorted(by_type.items(), key=lambda item: (-count(item[1]), str(item[0])))
    max_type = max((count(value) for _, value in type_items), default=0) or 1
    type_bars = "".join(
        (
            f'<div class="bar-row"><span class="bar-label">{_escape_html(name)}</span>'
            f'<span class="bar-track"><span class="bar-fill type" '
            f'style="width:{count(value) / max_type * 100:.1f}%"></span></span>'
            f'<span class="bar-count">{count(value)}</span></div>'
        )
        for name, value in type_items
    ) or '<p class="muted">No alerts generated.</p>'

    company_items = sorted(
        by_company.items(), key=lambda item: (-count(item[1]), str(item[0]))
    )
    max_company = max((count(value) for _, value in company_items), default=0) or 1
    company_bars = "".join(
        (
            f'<div class="bar-row"><span class="bar-label">{_escape_html(name)}</span>'
            f'<span class="bar-track"><span class="bar-fill company" '
            f'style="width:{count(value) / max_company * 100:.1f}%"></span></span>'
            f'<span class="bar-count">{count(value)}</span></div>'
        )
        for name, value in company_items
    ) or '<p class="muted">No company matches.</p>'

    alert_rows = []
    for alert in alert_items:
        severity = str(alert.get("severity") or "Low")
        badge_class = severity_colors.get(severity, "low")
        actions = alert.get("recommended_actions") or []
        action_html = "<br>".join(_escape_html(action) for action in actions)
        alert_rows.append(
            "<tr>"
            f'<td><span class="badge {badge_class}">{_escape_html(severity)}</span></td>'
            f'<td class="num">{count(alert.get("severity_score"))}</td>'
            f'<td>{_escape_html(alert.get("post_id"))}</td>'
            f'<td>{_escape_html(alert.get("source"))}</td>'
            f'<td>{_escape_html(alert.get("company_name"))}</td>'
            f'<td>{_escape_html(alert.get("threat_type"))}</td>'
            f'<td class="num">{count(alert.get("volume_estimate")):,}</td>'
            f'<td>{_escape_html(alert.get("explanation"))}</td>'
            f'<td class="actions">{action_html}</td>'
            f'<td><details><summary>Masked text</summary>'
            f'{_escape_html(alert.get("masked_text"))}</details></td>'
            "</tr>"
        )
    alert_table = (
        "".join(alert_rows)
        if alert_rows
        else '<tr><td colspan="10" class="muted">No alerts generated.</td></tr>'
    )

    css = """
    :root { color-scheme: dark; }
    * { box-sizing: border-box; }
    body { margin: 0; background: #0b1120; color: #e2e8f0;
           font-family: "Segoe UI", Roboto, Helvetica, Arial, sans-serif; line-height: 1.5; }
    main { max-width: 1400px; margin: 0 auto; padding: 32px 24px 48px; }
    header { border-bottom: 1px solid #1e293b; padding-bottom: 18px; margin-bottom: 20px; }
    h1 { margin: 4px 0 6px; font-size: 2rem; letter-spacing: -0.02em; }
    h2 { font-size: 1.05rem; margin: 0 0 14px; color: #f8fafc; }
    .eyebrow { margin: 0; color: #38bdf8; font-size: 0.78rem; font-weight: 700;
               letter-spacing: 0.12em; text-transform: uppercase; }
    .muted { color: #94a3b8; margin: 0; }
    .notice { background: #172554; border: 1px solid #1d4ed8; color: #dbeafe;
              border-radius: 10px; padding: 10px 14px; margin: 0 0 22px; font-size: 0.9rem; }
    .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
            gap: 12px; margin-bottom: 22px; }
    .kpi { background: #111c33; border: 1px solid #1e293b; border-radius: 12px; padding: 14px 16px; }
    .kpi .value { font-size: 1.65rem; font-weight: 700; color: #f8fafc; }
    .kpi .label { color: #94a3b8; font-size: 0.78rem; text-transform: uppercase;
                  letter-spacing: 0.08em; }
    .panel { background: #111c33; border: 1px solid #1e293b; border-radius: 12px;
             padding: 18px; margin-bottom: 18px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(340px, 1fr)); gap: 18px; }
    .grid .panel { margin-bottom: 0; }
    .bar-row { display: grid; grid-template-columns: 150px 1fr 48px; gap: 10px;
               align-items: center; margin-bottom: 9px; }
    .bar-label { color: #cbd5e1; font-size: 0.86rem; overflow-wrap: anywhere; }
    .bar-track { background: #1e293b; border-radius: 999px; height: 10px; overflow: hidden; }
    .bar-fill { display: block; height: 100%; border-radius: 999px; background: #38bdf8; }
    .bar-fill.critical { background: #ef4444; }
    .bar-fill.high { background: #f97316; }
    .bar-fill.medium { background: #eab308; }
    .bar-fill.low { background: #38bdf8; }
    .bar-fill.type { background: #a78bfa; }
    .bar-fill.company { background: #34d399; }
    .bar-count { text-align: right; font-variant-numeric: tabular-nums; color: #f8fafc; }
    .table-wrap { overflow-x: auto; }
    table { border-collapse: collapse; width: 100%; font-size: 0.82rem; }
    th, td { border-bottom: 1px solid #1e293b; padding: 9px 10px; text-align: left;
             vertical-align: top; }
    th { color: #94a3b8; text-transform: uppercase; letter-spacing: 0.06em;
         font-size: 0.7rem; white-space: nowrap; }
    td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
    td.actions { min-width: 220px; color: #cbd5e1; }
    .badge { display: inline-block; border-radius: 999px; padding: 2px 9px;
             font-size: 0.72rem; font-weight: 700; color: #0b1120; }
    .badge.critical { background: #ef4444; color: #fff; }
    .badge.high { background: #f97316; }
    .badge.medium { background: #eab308; }
    .badge.low { background: #38bdf8; }
    details summary { cursor: pointer; color: #38bdf8; }
    footer { border-top: 1px solid #1e293b; margin-top: 26px; padding-top: 16px;
             color: #94a3b8; font-size: 0.82rem; }
    @media print {
      body { background: #fff; color: #111; }
      .panel, .kpi { background: #fff; border-color: #ddd; }
      h1, h2, .kpi .value, .bar-count { color: #111; }
    }
    """

    generated_at = _escape_html(summary.get("generated_at") or "unknown")
    html_text = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LeakWatch Lite Alert Report</title>
<style>{css}</style>
</head>
<body>
<main>
<header>
<p class="eyebrow">LeakWatch Lite &middot; Round 2 deliverable</p>
<h1>Threat Alert Report</h1>
<p class="muted">Generated {generated_at} &middot; Fictional practice data only</p>
</header>
<p class="notice">This report contains only masked text from the supplied fictional starter kit.
It is a rule-based triage aid and requires human review before any action.</p>
<section class="kpis">
<div class="kpi"><div class="value">{count(collection.get("total_raw_posts"))}</div><div class="label">Raw posts</div></div>
<div class="kpi"><div class="value">{count(cleaning.get("unique_posts"))}</div><div class="label">Unique posts</div></div>
<div class="kpi"><div class="value">{count(matching.get("matched_posts"))}</div><div class="label">Matched posts</div></div>
<div class="kpi"><div class="value">{count(alert_summary.get("total_alerts"))}</div><div class="label">Alerts</div></div>
<div class="kpi"><div class="value">{ratio(metrics.get("precision"))}</div><div class="label">Precision</div></div>
<div class="kpi"><div class="value">{ratio(metrics.get("recall"))}</div><div class="label">Recall</div></div>
<div class="kpi"><div class="value">{ratio(type_metrics.get("accuracy"))}</div><div class="label">Type accuracy</div></div>
</section>
<section class="panel">
<h2>Alerts by severity</h2>
{severity_bars}
</section>
<div class="grid">
<section class="panel"><h2>Alerts by threat type</h2>{type_bars}</section>
<section class="panel"><h2>Alerts by company</h2>{company_bars}</section>
</div>
<section class="panel" style="margin-top:18px">
<h2>Alert queue</h2>
<div class="table-wrap">
<table>
<thead><tr><th>Severity</th><th>Score</th><th>Post</th><th>Source</th><th>Company</th>
<th>Type</th><th>Volume</th><th>Explanation</th><th>Recommended actions</th><th>Text</th></tr></thead>
<tbody>{alert_table}</tbody>
</table>
</div>
</section>
<footer>
<p>LeakWatch Lite is a defensive, rule-based prototype built on fictional data. It does not access
real forums or Telegram. Severity scores are additive and capped at 100; thresholds are
Critical &ge; 100, High &ge; 70, Medium &ge; 45, and Low &lt; 45.</p>
</footer>
</main>
</body>
</html>
"""
    output_path.write_text(html_text, encoding="utf-8")
    return str(output_path)


def build_labeled_results(
    labels: list[dict[str, Any]],
    matched_posts: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Build a per-label comparison table for the evaluation report.

    Args:
        labels: Ground-truth labels.
        matched_posts: Posts with company match annotations.
        alerts: Generated alerts.

    Returns:
        A list of dictionaries showing expected and predicted company/type for
        every labeled post.
    """
    match_by_id = {str(post.get("id")): post for post in matched_posts}
    alert_by_id = {str(alert.get("post_id")): alert for alert in alerts}
    results: list[dict[str, Any]] = []
    for label in labels:
        post_id = str(label.get("post_id") or "")
        expected_company = label.get("company")
        expected_type = label.get("type")
        post = match_by_id.get(post_id)
        alert = alert_by_id.get(post_id)
        predicted_company = post.get("matched_company") if post else None
        predicted_type = alert.get("threat_type") if alert else None
        results.append(
            {
                "post_id": post_id,
                "expected_company": expected_company,
                "predicted_company": predicted_company,
                "company_correct": predicted_company == expected_company,
                "expected_type": expected_type,
                "predicted_type": predicted_type,
                "type_correct": predicted_type == expected_type,
                "severity": alert.get("severity") if alert else None,
                "severity_score": alert.get("severity_score") if alert else None,
                "matched_evidence": post.get("match_evidence", []) if post else [],
            }
        )
    return results


def run_pipeline(args: argparse.Namespace) -> dict[str, Any]:
    """Run the complete collect, clean, match, and alert pipeline.

    Args:
        args: Parsed command-line arguments supplying input and output paths.

    Returns:
        The summary dictionary that is also written to ``summary.json``.

    Raises:
        Exception: Propagates unexpected fatal errors to :func:`main` after
            logging them.
    """
    output_dir = Path(args.output_dir) if args.output_dir else DEFAULT_OUTPUT_DIR
    output_dir.mkdir(parents=True, exist_ok=True)

    leet_path = Path(args.leet_map) if args.leet_map else DEFAULT_LEET_MAP
    telegram_path = Path(args.telegram) if args.telegram else DEFAULT_TELEGRAM
    watchlist_path = Path(args.watchlist) if args.watchlist else DEFAULT_WATCHLIST
    labels_path = Path(args.labels) if args.labels else DEFAULT_LABELS
    forum_entry = args.forum_entry or "index.html"
    if args.forum_base_dir:
        forum_base_dir: str | Path | None = args.forum_base_dir
    elif is_http_url(forum_entry):
        forum_base_dir = None
    else:
        forum_base_dir = DEFAULT_FORUM_BASE_DIR

    LOGGER.info("Stage 1/4: collecting forum and Telegram posts")
    leet_map = load_leet_map(leet_path)
    forum_posts, scrape_report = scrape_forum(forum_entry, forum_base_dir)
    telegram_messages, telegram_errors = load_telegram_messages(telegram_path)
    raw_posts = forum_posts + telegram_messages
    LOGGER.info(
        "Collected %d forum posts and %d Telegram messages (%d total)",
        len(forum_posts),
        len(telegram_messages),
        len(raw_posts),
    )
    if telegram_errors:
        LOGGER.warning("Telegram validation warnings: %d", len(telegram_errors))

    LOGGER.info("Stage 2/4: masking, normalizing, and deduplicating posts")
    cleaned_posts, duplicates = clean_posts(raw_posts, leet_map)
    LOGGER.info(
        "Cleaned posts: %d unique, %d duplicates removed",
        len(cleaned_posts),
        len(duplicates),
    )

    LOGGER.info("Stage 3/4: matching watchlisted companies")
    watchlist = load_watchlist(watchlist_path)
    rules = build_company_rules(watchlist, leet_map)
    matched_posts = match_posts(cleaned_posts, rules, leet_map)
    matched_only = [post for post in matched_posts if post.get("matched_company")]
    labels = load_labels(labels_path)
    match_metrics = evaluate_matches(matched_posts, labels)
    LOGGER.info(
        "Matched %d posts; labeled precision=%.4f recall=%.4f f1=%.4f",
        len(matched_only),
        match_metrics["precision"],
        match_metrics["recall"],
        match_metrics["f1"],
    )

    LOGGER.info("Stage 4/4: classifying threats and generating alerts")
    alerts = generate_alerts(matched_posts)
    alert_summary = summarize_alerts(alerts)
    type_metrics = evaluate_threat_types(alerts, labels)
    labeled_results = build_labeled_results(labels, matched_posts, alerts)
    LOGGER.info(
        "Generated %d alerts; threat-type accuracy=%.4f",
        len(alerts),
        type_metrics["accuracy"],
    )

    outputs = {
        "cleaned_posts": str(output_dir / "cleaned_posts.json"),
        "duplicates": str(output_dir / "duplicates.json"),
        "matched_posts": str(output_dir / "matched_posts.json"),
        "company_matches": str(output_dir / "company_matches.json"),
        "alerts": str(output_dir / "alerts.json"),
        "evaluation": str(output_dir / "evaluation.json"),
        "summary": str(output_dir / "summary.json"),
        "report": str(output_dir / "report.html"),
    }
    write_json(outputs["cleaned_posts"], cleaned_posts)
    write_json(outputs["duplicates"], duplicates)
    write_json(outputs["matched_posts"], matched_posts)
    write_json(outputs["company_matches"], matched_only)
    write_json(outputs["alerts"], alerts)
    write_json(
        outputs["evaluation"],
        {
            "company_matching": match_metrics,
            "threat_type_classification": type_metrics,
            "labeled_post_results": labeled_results,
        },
    )

    summary: dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "config": {
            "forum_entry": str(forum_entry),
            "forum_base_dir": str(forum_base_dir) if forum_base_dir is not None else None,
            "telegram_path": str(telegram_path),
            "watchlist_path": str(watchlist_path),
            "labels_path": str(labels_path),
            "leet_map_path": str(leet_path),
        },
        "collection": {
            "forum_posts": len(forum_posts),
            "telegram_messages": len(telegram_messages),
            "telegram_errors": telegram_errors,
            "total_raw_posts": len(raw_posts),
            "forum_scrape_report": scrape_report,
        },
        "cleaning": {
            "unique_posts": len(cleaned_posts),
            "duplicates_removed": len(duplicates),
        },
        "matching": {
            "watchlist_companies": len(watchlist),
            "matched_posts": len(matched_only),
            "unmatched_posts": len(cleaned_posts) - len(matched_only),
            "metrics": match_metrics,
        },
        "alerts": alert_summary,
        "threat_type_metrics": type_metrics,
        "outputs": outputs,
    }
    write_json(outputs["summary"], summary)
    write_html_report(outputs["report"], summary, alerts)
    for name, path in outputs.items():
        LOGGER.info("Wrote %s: %s", name, path)
    return summary


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the command-line argument parser for the pipeline.

    Returns:
        Configured ``argparse.ArgumentParser`` with input/output options.
    """
    parser = argparse.ArgumentParser(
        description="LeakWatch Lite: collect, clean, match, and alert on fictional leak data."
    )
    parser.add_argument(
        "--forum-entry",
        help="Forum entry page (relative file, local path, or http(s) URL).",
    )
    parser.add_argument(
        "--forum-base-dir",
        help="Directory used to resolve relative local forum pages.",
    )
    parser.add_argument("--telegram", help="Path to telegram_messages.json.")
    parser.add_argument("--watchlist", help="Path to watchlist.json.")
    parser.add_argument("--labels", help="Path to labels_sample.json.")
    parser.add_argument("--leet-map", help="Path to leet_map.json.")
    parser.add_argument("--output-dir", help="Directory for JSON outputs.")
    parser.add_argument("--log-file", help="Path to the pipeline log file.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entry point.

    Args:
        argv: Optional list of command-line arguments; defaults to ``sys.argv``.

    Returns:
        Process exit code: ``0`` on success, ``1`` on fatal failure.
    """
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    log_path = configure_logging(args.log_file or DEFAULT_LOG_FILE)
    LOGGER.info("LeakWatch Lite pipeline starting; log file: %s", log_path)
    try:
        summary = run_pipeline(args)
    except Exception as exc:  # pragma: no cover - defensive top-level guard
        LOGGER.exception("Pipeline failed: %s", exc)
        return 1
    LOGGER.info(
        "Pipeline completed: %d raw posts, %d unique, %d matched, %d alerts",
        summary["collection"]["total_raw_posts"],
        summary["cleaning"]["unique_posts"],
        summary["matching"]["matched_posts"],
        summary["alerts"]["total_alerts"],
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
