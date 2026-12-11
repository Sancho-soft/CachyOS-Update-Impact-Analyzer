"""Arch Linux / CachyOS news fetcher and package impact matcher."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from .models import NewsAlert

ARCH_NEWS_RSS_URL = "https://archlinux.org/feeds/news/"

_INTERVENTION_KEYWORDS: tuple[str, ...] = (
    "manual intervention",
    "requires manual",
    "before upgrading",
    "prior to upgrading",
    "pacman -sdd",
    "pacman -syu --overwrite",
    "--overwrite",
    "must be removed",
    "breaking change",
)

_HTML_TAG_RE = re.compile(r"<[^>]+>")


def _strip_html(text: str) -> str:
    cleaned = _HTML_TAG_RE.sub(" ", text)
    return " ".join(cleaned.split())


def parse_news_payload(raw_text: str, source_name: str = "Arch Linux News") -> list[dict[str, str]]:
    """Parse RSS XML or JSON news items into normalized dicts."""
    stripped = raw_text.strip()
    if not stripped:
        return []

    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
            rows = payload if isinstance(payload, list) else payload.get("items", [])
            items: list[dict[str, str]] = []
            for row in rows:
                if isinstance(row, dict):
                    items.append(
                        {
                            "source": str(row.get("source", source_name)),
                            "title": str(row.get("title", "")),
                            "published": str(row.get("published", row.get("pubDate", ""))),
                            "link": str(row.get("link", "")),
                            "summary": _strip_html(str(row.get("summary", row.get("description", "")))),
                        }
                    )
            return items
        except (json.JSONDecodeError, TypeError):
            return []

    items = []
    try:
        root = ET.fromstring(stripped)
    except ET.ParseError:
        return []

    # RSS 2.0 <channel><item>
    for item in root.findall(".//item"):
        title = (item.findtext("title") or "").strip()
        link = (item.findtext("link") or "").strip()
        pub_date = (item.findtext("pubDate") or "").strip()
        desc = _strip_html(item.findtext("description") or "")
        if title:
            items.append(
                {
                    "source": source_name,
                    "title": title,
                    "published": pub_date,
                    "link": link,
                    "summary": desc,
                }
            )

    # Atom <entry> fallback
    if not items:
        ns = {"atom": "http://www.w3.org/2005/Atom"}
        for entry in root.findall(".//atom:entry", ns) or root.findall(".//entry"):
            title = (entry.findtext("atom:title", namespaces=ns) or entry.findtext("title") or "").strip()
            link_el = entry.find("atom:link", ns) or entry.find("link")
            link = link_el.attrib.get("href", "") if link_el is not None else ""
            pub = (
                entry.findtext("atom:updated", namespaces=ns)
                or entry.findtext("updated")
                or ""
            ).strip()
            summary = _strip_html(
                entry.findtext("atom:summary", namespaces=ns)
                or entry.findtext("summary")
                or entry.findtext("atom:content", namespaces=ns)
                or ""
            )
            if title:
                items.append(
                    {
                        "source": source_name,
                        "title": title,
                        "published": pub,
                        "link": link,
                        "summary": summary,
                    }
                )

    return items


def match_news_items(
    items: list[dict[str, str]],
    updated_packages: list[str],
    limit: int = 10,
) -> list[NewsAlert]:
    """Match news entries against updated package names and manual intervention keywords."""
    if not items or not updated_packages:
        return []

    candidate_pkgs = [pkg for pkg in updated_packages if len(pkg) >= 3]
    compiled = [
        (pkg, re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(pkg)}(?![A-Za-z0-9_-])", re.IGNORECASE))
        for pkg in candidate_pkgs
    ]

    alerts: list[NewsAlert] = []
    for item in items[:limit]:
        title = item.get("title", "")
        summary = item.get("summary", "")
        haystack = f"{title}\n{summary}"
        matched = [pkg for pkg, pattern in compiled if pattern.search(haystack)]
        lowered = haystack.lower()
        is_manual = any(kw in lowered for kw in _INTERVENTION_KEYWORDS)

        if matched or is_manual:
            alerts.append(
                NewsAlert(
                    source=item.get("source", "Arch Linux News"),
                    title=title,
                    published=item.get("published", ""),
                    link=item.get("link", ""),
                    matched_packages=matched,
                    manual_intervention=is_manual,
                    summary=summary[:280] + ("..." if len(summary) > 280 else ""),
                )
            )
    return alerts


def collect_news_alerts(
    updated_packages: list[str],
    fetch_news: bool = False,
    news_file: str | None = None,
    timeout: int = 5,
) -> tuple[list[NewsAlert], list[str]]:
    """Load news from a local file or remote Arch Linux RSS feed and match against updates."""
    warnings: list[str] = []
    raw_items: list[dict[str, str]] = []

    if news_file:
        path = Path(news_file)
        if not path.is_file():
            warnings.append(f"News file not found: {news_file}")
        else:
            try:
                raw_items = parse_news_payload(path.read_text(encoding="utf-8", errors="replace"))
            except OSError as exc:
                warnings.append(f"Failed to read news file {news_file}: {exc}")
    elif fetch_news:
        req = urllib.request.Request(
            ARCH_NEWS_RSS_URL,
            headers={"User-Agent": "cachyos-update-impact-analyzer/0.1.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                raw_text = resp.read().decode("utf-8", errors="replace")
                raw_items = parse_news_payload(raw_text)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            warnings.append(f"Could not fetch Arch Linux News RSS ({exc}); continuing without news.")

    return match_news_items(raw_items, updated_packages), warnings
