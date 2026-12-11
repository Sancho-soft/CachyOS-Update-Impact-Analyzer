"""Unit tests for Arch/CachyOS news parsing and matching."""

from __future__ import annotations

import unittest

from cachyos_impact.news import match_news_items, parse_news_payload


class TestNews(unittest.TestCase):
    def test_rss_parsing_and_word_boundary_matching(self) -> None:
        rss_xml = """<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0">
  <channel>
    <title>Arch Linux News</title>
    <item>
      <title>grub 2:2.18 update requires manual intervention</title>
      <link>https://archlinux.org/news/grub-218/</link>
      <pubDate>Thu, 10 Dec 2026 12:00:00 +0000</pubDate>
      <description>&lt;p&gt;Run grub-install before rebooting.&lt;/p&gt;</description>
    </item>
    <item>
      <title>Unrelated plasma-meta note</title>
      <link>https://archlinux.org/news/plasma/</link>
      <description>Normal update.</description>
    </item>
  </channel>
</rss>
"""
        items = parse_news_payload(rss_xml)
        self.assertEqual(len(items), 2)

        alerts = match_news_items(items, ["grub", "bash"])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0].matched_packages, ["grub"])
        self.assertTrue(alerts[0].manual_intervention)
        self.assertIn("Run grub-install", alerts[0].summary)

    def test_json_news_parsing(self) -> None:
        payload = '[{"title": "linux-firmware split", "summary": "Manual intervention with --overwrite", "link": "https://example.com"}]'
        items = parse_news_payload(payload)
        alerts = match_news_items(items, ["linux-firmware"])
        self.assertEqual(len(alerts), 1)
        self.assertTrue(alerts[0].manual_intervention)


if __name__ == "__main__":
    unittest.main()
