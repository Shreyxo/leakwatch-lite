"""Forum scraping and Telegram ingestion for LeakWatch Lite."""

from __future__ import annotations

import json
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)

DEFAULT_FORUM_ENTRY = "index.html"
DEFAULT_TELEGRAM_PATH = "data/telegram_messages.json"
REQUEST_TIMEOUT_SECONDS = 10
MAX_DISCOVERED_PAGES = 100

_ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_DMY_DATE_RE = re.compile(r"^(\d{2})/(\d{2})/(\d{4})$")
_WHITESPACE_RE = re.compile(r"\s+")


def normalize_date(raw: str) -> str:
    """Normalize supported date strings to ISO ``YYYY-MM-DD``.

    Args:
        raw: Date text from a forum post, expected as ``YYYY-MM-DD`` or
            ``DD/MM/YYYY``.

    Returns:
        The ISO date when parseable, otherwise the stripped original string.
    """
    if not isinstance(raw, str):
        return ""
    value = raw.strip()
    if _ISO_DATE_RE.match(value):
        return value
    match = _DMY_DATE_RE.match(value)
    if match:
        day, month, year = match.groups()
        try:
            return datetime.strptime(f"{year}-{month}-{day}", "%Y-%m-%d").strftime(
                "%Y-%m-%d"
            )
        except ValueError:
            return value
    return value


def is_http_url(location: str) -> bool:
    """Return True when a location uses an HTTP or HTTPS scheme.

    Args:
        location: URL or filesystem path.

    Returns:
        ``True`` for HTTP(S) URLs, otherwise ``False``.
    """
    parsed = urlparse(str(location))
    return parsed.scheme in {"http", "https"}


def fetch_html(location: str | Path, base_dir: str | Path | None = None) -> str | None:
    """Fetch HTML from an HTTP(S) URL or read it from local disk.

    Args:
        location: URL or path. Relative filesystem paths can be resolved via
            ``base_dir``.
        base_dir: Optional directory used to resolve relative paths.

    Returns:
        The decoded HTML text, or ``None`` when the resource is unreachable,
        missing, or unreadable. Errors are logged and never raised.

    Raises:
        requests.RequestException: Caught internally and converted to ``None``.
    """
    location = str(location)
    try:
        if is_http_url(location):
            response = requests.get(location, timeout=REQUEST_TIMEOUT_SECONDS)
            response.raise_for_status()
            return response.text
        path = Path(location)
        if base_dir is not None and not path.is_absolute():
            path = Path(base_dir) / path
        if not path.is_file():
            logger.warning("Forum resource not found: %s", path)
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except (requests.RequestException, OSError) as exc:
        logger.warning("Failed to fetch %s: %s", location, exc)
        return None


def resolve_link(base_location: str, href: str) -> str:
    """Resolve a relative href against the current page location.

    Args:
        base_location: URL or path of the page containing the link.
        href: Raw ``href`` attribute value.

    Returns:
        An absolute URL (for HTTP pages) or a normalized filesystem path.
    """
    if is_http_url(base_location):
        return urljoin(str(base_location), href)
    base_path = Path(base_location)
    if href.startswith(("/", "\\")):
        return str(Path(href))
    return str(base_path.parent / href)


def clean_node_text(node: Any) -> str:
    """Extract readable plain text from a BeautifulSoup node.

    ``<br>`` elements become spaces and all whitespace is collapsed. Returns an
    empty string for missing nodes or non-string values.

    Args:
        node: BeautifulSoup tag, string, or ``None``.

    Returns:
        Collapsed plain text without leading/trailing whitespace.
    """
    if node is None:
        return ""
    for br in node.find_all("br"):
        br.replace_with(" ")
    text = node.get_text(" ", strip=True)
    return _WHITESPACE_RE.sub(" ", text).strip()


def is_thread_href(href: str) -> bool:
    """Check whether an index link points to a local thread page.

    Rejects external URLs, anchors, directory traversal links, and pagination
    targets so that only thread pages are queued for scraping.

    Args:
        href: Raw link target from an index page.

    Returns:
        ``True`` when the link should be treated as a thread page.
    """
    if not href:
        return False
    lowered = href.strip().lower()
    if lowered.startswith(("http://", "https://", "#", "mailto:", "javascript:")):
        return False
    if ".." in Path(lowered).parts:
        return False
    filename = Path(urlparse(lowered).path).name.lower()
    if "index" in filename:
        return False
    return filename.endswith(".html")


def parse_index_page(
    html: str, page_location: str
) -> tuple[list[dict[str, str]], list[str]]:
    """Extract thread links and pagination targets from a forum index page.

    Args:
        html: Raw HTML of an index page.
        page_location: URL or path used to resolve relative links.

    Returns:
        A tuple ``(thread_links, pagination_links)``. Thread entries contain
        ``href``, ``url``, ``title`` and ``post_count``. Pagination links are
        resolved absolute locations and exclude already-visited-page markers
        through the caller's visited set.
    """
    soup = BeautifulSoup(html, "html.parser")
    thread_links: list[dict[str, str]] = []
    pagination_links: list[str] = []

    list_container = soup.select_one("ul.thread-list")
    if list_container is not None:
        for anchor in list_container.find_all("a", href=True):
            href = anchor.get("href", "").strip()
            if not is_thread_href(href):
                continue
            parent = anchor.find_parent("li")
            small = parent.find("small") if parent is not None else None
            thread_links.append(
                {
                    "href": href,
                    "url": resolve_link(page_location, href),
                    "title": clean_node_text(anchor),
                    "post_count": clean_node_text(small),
                }
            )

    for pagination in soup.select("p.pagination a[href]"):
        href = pagination.get("href", "").strip()
        if not href or href.startswith("#"):
            continue
        pagination_links.append(resolve_link(page_location, href))

    return thread_links, pagination_links


def parse_thread_page(html: str, thread_location: str) -> list[dict[str, Any]]:
    """Parse posts from a thread page, tolerating malformed markup.

    The parser handles unclosed ``div`` elements and missing metadata (such as
    the missing author on a malformed post) by reading each ``div.post`` node
    independently and using nearest-element lookups rather than relying on a
    strict tree hierarchy.

    Args:
        html: Raw HTML of a thread page.
        thread_location: URL or path of the thread page.

    Returns:
        A list of post dictionaries with keys ``id``, ``source``, ``author``,
        ``date``, ``text``, ``thread_title`` and ``thread_url``. Posts without
        an ``id`` receive a deterministic fallback id based on their position.
    """
    soup = BeautifulSoup(html, "html.parser")
    thread_node = soup.select_one("h1.thread-title")
    thread_title = clean_node_text(thread_node)
    posts: list[dict[str, Any]] = []

    starts = [
        match.start()
        for match in re.finditer(r"<div\b[^>]*class=['\"]post['\"]", html)
    ]
    chunks = [
        html[start : starts[index + 1] if index + 1 < len(starts) else len(html)]
        for index, start in enumerate(starts)
    ]

    for position, chunk in enumerate(chunks):
        lowered = chunk.lower()
        cut_positions = []
        for marker in ("<p class='notice'", '<p class="notice"', "<p>end of thread"):
            idx = lowered.find(marker)
            if idx != -1:
                cut_positions.append(idx)
        if cut_positions:
            chunk = chunk[: min(cut_positions)]

        post_node = BeautifulSoup(chunk, "html.parser").select_one("div.post")
        if post_node is None:
            continue
        meta = post_node.select_one(".post-meta")
        author_node = post_node.select_one(".author")
        date_node = post_node.select_one(".date")
        body_node = post_node.select_one(".post-body")

        post_id = (post_node.get("id") or "").strip()
        if not post_id:
            post_id = f"f-unknown-{position + 1}"

        raw_date = clean_node_text(date_node)
        posts.append(
            {
                "id": post_id,
                "source": "forum",
                "author": clean_node_text(author_node),
                "date": normalize_date(raw_date),
                "text": clean_node_text(body_node),
                "thread_title": thread_title,
                "thread_url": str(thread_location),
                "meta_present": meta is not None,
            }
        )

    return posts


def scrape_forum(
    entry_location: str | Path = DEFAULT_FORUM_ENTRY,
    base_dir: str | Path | None = "data/mock_forum",
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Scrape all reachable forum threads starting from an index page.

    Performs breadth-first traversal across pagination links and thread pages.
    Broken links and malformed pages are logged and skipped without aborting
    the crawl. External links are never followed.

    Args:
        entry_location: Entry page URL or path (default ``index.html``).
        base_dir: Optional directory used to resolve relative local paths.

    Returns:
        A tuple ``(posts, report)`` where ``report`` summarizes visited pages,
        discovered threads, failed fetches, and parse warnings.
    """
    entry = str(entry_location)
    if not is_http_url(entry) and base_dir is not None and not Path(entry).is_absolute():
        entry = str(Path(base_dir) / entry)

    visited_pages: set[str] = set()
    queue: list[str] = [entry]
    posts: list[dict[str, Any]] = []
    report: dict[str, Any] = {
        "entry": entry,
        "pages_visited": 0,
        "index_pages": 0,
        "threads_discovered": 0,
        "threads_scraped": 0,
        "failed_pages": [],
        "malformed_threads": [],
    }
    discovered_threads: list[str] = []

    while queue and report["pages_visited"] < MAX_DISCOVERED_PAGES:
        current = queue.pop(0)
        if current in visited_pages:
            continue
        visited_pages.add(current)
        html = fetch_html(current)
        report["pages_visited"] += 1
        if html is None:
            report["failed_pages"].append(current)
            continue

        soup = BeautifulSoup(html, "html.parser")
        is_index = soup.select_one("ul.thread-list") is not None or "index" in Path(
            urlparse(current).path
        ).name.lower()

        if is_index:
            report["index_pages"] += 1
            thread_links, pagination_links = parse_index_page(html, current)
            for link in thread_links:
                if link["url"] not in discovered_threads:
                    discovered_threads.append(link["url"])
            for page_link in pagination_links:
                if page_link not in visited_pages and page_link not in queue:
                    queue.append(page_link)
            continue

        thread_posts = parse_thread_page(html, current)
        if thread_posts:
            report["threads_scraped"] += 1
            posts.extend(thread_posts)
        if not html.rstrip().endswith("</html>"):
            report["malformed_threads"].append(current)

    for thread_url in discovered_threads:
        if thread_url not in visited_pages:
            visited_pages.add(thread_url)
            html = fetch_html(thread_url)
            report["pages_visited"] += 1
            if html is None:
                report["failed_pages"].append(thread_url)
                continue
            thread_posts = parse_thread_page(html, thread_url)
            if thread_posts:
                report["threads_scraped"] += 1
                posts.extend(thread_posts)
            if not html.rstrip().endswith("</html>"):
                report["malformed_threads"].append(thread_url)

    report["threads_discovered"] = len(discovered_threads)
    return posts, report


def load_telegram_messages(
    path: str | Path = DEFAULT_TELEGRAM_PATH,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Load and validate Telegram messages from the practice JSON file.

    Args:
        path: Path to ``telegram_messages.json``.

    Returns:
        A tuple ``(messages, errors)``. Valid messages are normalized to the
        same shape as forum posts with ``id`` set from ``msg_id`` and
        ``source`` set to ``"telegram"``. Invalid records are skipped and
        described in ``errors``.

    Raises:
        FileNotFoundError: Propagated if the dataset path does not exist.
    """
    path = Path(path)
    with path.open("r", encoding="utf-8") as handle:
        raw = json.load(handle)

    if not isinstance(raw, list):
        return [], [f"Expected a list of messages in {path}"]

    messages: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, entry in enumerate(raw):
        if not isinstance(entry, dict):
            errors.append(f"Entry #{index} is not an object")
            continue
        msg_id = str(entry.get("msg_id") or "").strip()
        text = entry.get("text")
        if not msg_id or not isinstance(text, str):
            errors.append(f"Entry #{index} missing msg_id or text")
            continue
        messages.append(
            {
                "id": msg_id,
                "msg_id": msg_id,
                "source": "telegram",
                "channel": str(entry.get("channel") or ""),
                "date": normalize_date(str(entry.get("date") or "").split("T")[0]),
                "datetime": str(entry.get("date") or ""),
                "text": text,
                "views": entry.get("views"),
            }
        )
    return messages, errors
