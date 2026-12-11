"""Unit tests for ALPM version parsing and comparison."""

from __future__ import annotations

import unittest

from cachyos_impact.versioning import classify_version_change, parse_alpm_version, vercmp


class TestVersioning(unittest.TestCase):
    def test_parse_epoch_and_pkgrel(self) -> None:
        parsed = parse_alpm_version("2:2.16-1.1")
        self.assertEqual(parsed.epoch, 2)
        self.assertEqual(parsed.pkgver, "2.16")
        self.assertEqual(parsed.pkgrel, "1.1")

    def test_vercmp_basic_and_decimal_pkgrel(self) -> None:
        self.assertEqual(vercmp("1.0-1", "1.0-1"), 0)
        self.assertEqual(vercmp("1.0-1", "1.0-1.1"), -1)
        self.assertEqual(vercmp("1.0-1.1", "1.0-1.2"), -1)
        self.assertEqual(vercmp("1.0-2", "1.0-1.9"), 1)
        self.assertEqual(vercmp("1:1.0-1", "2.0-1"), 1)

    def test_vercmp_prerelease_and_numeric_alpha(self) -> None:
        self.assertEqual(vercmp("1.0rc1-1", "1.0-1"), -1)
        self.assertEqual(vercmp("1.0a-1", "1.0b-1"), -1)
        self.assertEqual(vercmp("7.3.6-1", "7.3.8-1"), -1)
        self.assertEqual(vercmp("5.9-5", "5.9-4"), 1)

    def test_classify_version_change(self) -> None:
        self.assertEqual(classify_version_change("1.0-1", "1.0-1"), "unchanged")
        self.assertEqual(classify_version_change("1.0-1", "1.0-1.1"), "rebuild_only")
        self.assertEqual(classify_version_change("7.3.6-1", "7.3.8-1"), "patch")
        self.assertEqual(classify_version_change("3.14.10-1", "3.15.0-1"), "minor")
        self.assertEqual(classify_version_change("2.44-1", "3.0-1"), "major")
        self.assertEqual(classify_version_change("1.0-1", "1:0.5-1"), "epoch_bump")
        self.assertEqual(classify_version_change("5.9-5", "5.9-4"), "downgrade")


if __name__ == "__main__":
    unittest.main()
