# LeakWatch Lite

LeakWatch Lite is a Python-based dark-web/forum intelligence prototype built for the UmbraSight Internship Challenge (Round 2). It processes **fictional practice data only** from a local mock forum and a Telegram-style JSON export, cleans and normalizes text, detects mentions of three watchlisted companies, classifies threat type/severity, and generates explainable JSON alerts.

## What it does

- **Collect**: Scrapes mock forum index pages and thread pages (including pagination, broken links, and malformed HTML) and loads Telegram messages from JSON.
- **Clean**: Normalizes text (lowercase, leetspeak decoding using `leet_map.json`, whitespace cleanup), masks emails (`s***@domain.test`), and removes exact/normalized duplicates.
- **Match**: Detects watchlisted companies using domain evidence, normalized phrase evidence, and compact brand-token evidence. Handles leetspeak (`Zyl0P4y`), spaced letters (`Z y l o P a y`), and avoids false positives like `mitra` meaning friend/song.
- **Alert**: Classifies threat type (`phishing`, `fake app`, `credential leak`, `data sale`, `other`), assigns rule-based severity (`Critical/High/Medium/Low`) with score factors, generates explanations and recommended actions.
- **Evaluate**: Computes precision/recall/F1 against `data/labels_sample.json` and writes evaluation results.
- **Report (optional bonus)**: Writes a self-contained, offline `output/report.html` dashboard with KPI cards, severity/type/company bars, and the full alert queue. No JavaScript or remote assets; every value is masked and HTML-escaped.

## Project structure

```text
.
├── scraper.py               # Forum scraping + Telegram ingestion
├── cleaner.py               # Normalization, email masking, deduplication
├── matcher.py               # Watchlist rules, company matching, metrics
├── alerts.py                # Threat classification, severity, alert generation
├── main.py                  # End-to-end pipeline CLI + HTML report
├── requirements.txt
├── README.md
└── data/                    # Fictional starter-kit inputs
    ├── mock_forum/          # index pages + 25 thread pages
    ├── telegram_messages.json
    ├── watchlist.json
    ├── leet_map.json
    └── labels_sample.json
```

`output/` and `logs/` are created automatically on the first run.

## Requirements

- Python 3.10+
- `requests`, `beautifulsoup4` (installed from `requirements.txt`)

## Setup

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

## Run

From the project root:

```powershell
python main.py
```

Optional arguments:

```powershell
python main.py --forum-entry index.html --forum-base-dir data/mock_forum --telegram data/telegram_messages.json --watchlist data/watchlist.json --labels data/labels_sample.json --leet-map data/leet_map.json --output-dir output --log-file logs/leakwatch.log
```

To scrape the mock forum over HTTP (optional):

```powershell
cd data/mock_forum
python -m http.server 8000
# in another terminal, from project root:
python main.py --forum-entry http://localhost:8000/index.html
```

## Outputs

Generated in `output/`:

- `cleaned_posts.json` - masked/normalized unique posts.
- `duplicates.json` - duplicate records removed during cleaning.
- `matched_posts.json` - cleaned posts annotated with company match evidence.
- `company_matches.json` - only posts matched to watchlist companies.
- `alerts.json` - threat alerts with severity, explanation, and recommended actions.
- `evaluation.json` - company-matching and threat-type metrics vs labels.
- `summary.json` - run summary, counts, config, and metric snapshot.
- `report.html` - self-contained static alert dashboard (bonus; open in any browser).

## Bonus feature

One optional bonus is implemented: a static HTML alert report written by `main.write_html_report`. It contains KPI cards, severity/type/company distribution bars, and the alert table with scores, evidence, explanations, recommended actions, and masked post text. All dynamic values pass through `_escape_html` (email masking + HTML escaping); the page uses inline CSS only, with no JavaScript, network requests, or external assets.

## Actual measured results (local run)

From the pipeline run on the supplied starter kit:

- Forum posts collected: **58**
- Telegram messages collected: **122**
- Total raw posts: **180**
- Unique after dedupe: **162** (18 duplicates removed)
- Watchlist-matched posts: **50**
- Alerts generated: **50** (Critical 11, High 29, Medium 10)
- Output files written: **8** (7 JSON + `report.html`)
- Company matching (40 labeled posts): **Precision 1.0000 / Recall 1.0000 / F1 1.0000** (TP=16, FP=0, FN=0, TN=24)
- Threat type classification (16 labeled typed posts): **Accuracy 1.0000**

The scraper also reports the expected broken/malformed cases: missing `thread_26.html`, missing `old/thread_05.html`, missing `thread_31.html`, and malformed `thread_14.html` (still parsed as `f-031` and `f-032`).

The metrics above are in-sample on the 40 fictional labeled posts; they show correctness on this dataset, not real-world generalization. A development test suite (114 tests) passed locally; tests and extended documentation are intentionally not included in this repository.

## Notes and limitations

- Rule-based matching/classification is tuned to this fictional dataset for transparent explainability; it is not a production ML detector.
- `"Other"` threat type covers access/breach/insider mentions that do not fit phishing, fake-app, credential-leak, or data-sale patterns.
- Emails are masked as `first-character***@domain.tld` before normalization, matching, deduplication, and output.
- Only fictional practice data is used; the system does not access real forums or Telegram channels.
- Matching is evidence-based (domain, phrase, compact token) and every alert includes its evidence, indicators, score factors, and recommended defensive actions for human review.
