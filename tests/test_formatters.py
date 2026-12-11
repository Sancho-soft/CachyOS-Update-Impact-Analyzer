"""Unit tests for output formatters."""

from __future__ import annotations

import json
import unittest

from cachyos_impact.analyzer import analyze_updates
from cachyos_impact.formatters import format_html, format_json, format_markdown, format_terminal
from cachyos_impact.models import PackageUpdate, SystemPosture


class TestFormatters(unittest.TestCase):
    def setUp(self) -> None:
        self.report = analyze_updates(
            updates=[
                PackageUpdate("linux-cachyos", "7.3.6-1", "7.3.8-1"),
                PackageUpdate("mesa", "3:26.3.1-5", "3:26.3.2-1"),
            ],
            installed={},
            posture=SystemPosture(
                distro="CachyOS",
                running_kernel="7.3.6-1-cachyos",
                cachyos_tier="znver4",
                bootloader="grub",
                initramfs="mkinitcpio",
                root_fs="btrfs",
                has_snapper=True,
                has_snap_pac=True,
            ),
        )

    def test_terminal_no_color(self) -> None:
        text = format_terminal(self.report, use_color=False, verbose=True)
        self.assertIn("CachyOS Update Impact Analyzer", text)
        self.assertNotIn("\033[", text)
        self.assertIn("linux-cachyos", text)

    def test_markdown_and_json_and_html(self) -> None:
        md = format_markdown(self.report)
        self.assertIn("# CachyOS Update Impact Report", md)
        self.assertIn("`linux-cachyos`", md)

        parsed = json.loads(format_json(self.report))
        self.assertEqual(parsed["total_packages"], 2)
        self.assertEqual(parsed["system_posture"]["cachyos_tier"], "znver4")

        html_doc = format_html(self.report)
        self.assertIn("<!DOCTYPE html>", html_doc)
        self.assertIn("linux-cachyos", html_doc)
        self.assertIn("applyFilters()", html_doc)


if __name__ == "__main__":
    unittest.main()
