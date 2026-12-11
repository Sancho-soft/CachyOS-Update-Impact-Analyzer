"""Unit tests for the CachyOS update impact and coherence analyzer."""

from __future__ import annotations

import unittest

from cachyos_impact.analyzer import analyze_updates
from cachyos_impact.models import InstalledPackage, NewsAlert, PackageUpdate, RiskLevel, SystemPosture


def _base_posture(has_snap_pac: bool = True, dkms: list[str] | None = None) -> SystemPosture:
    return SystemPosture(
        distro="CachyOS",
        running_kernel="7.3.6-1-cachyos",
        repo_priority=["cachyos-znver4", "cachyos", "core", "extra"],
        cachyos_tier="znver4",
        installed_kernels=["linux-cachyos"],
        bootloader="grub",
        initramfs="mkinitcpio",
        root_fs="btrfs",
        has_snapper=has_snap_pac,
        has_snap_pac=has_snap_pac,
        dkms_packages=dkms or [],
    )


class TestAnalyzer(unittest.TestCase):
    def test_empty_updates_is_low_risk(self) -> None:
        report = analyze_updates(updates=[], installed={}, posture=_base_posture())
        self.assertEqual(report.overall_risk_level, RiskLevel.LOW)
        self.assertEqual(report.overall_risk_score, 0)
        self.assertFalse(report.reboot_required)

    def test_kernel_nvidia_desync_raises_critical_alert(self) -> None:
        installed = {
            "linux-cachyos": InstalledPackage("linux-cachyos", "7.3.6-1"),
            "linux-cachyos-nvidia-open": InstalledPackage("linux-cachyos-nvidia-open", "7.3.6-1"),
            "linux-cachyos-headers": InstalledPackage("linux-cachyos-headers", "7.3.6-1"),
        }
        updates = [
            PackageUpdate("linux-cachyos", "7.3.6-1", "7.4.0-1"),
            PackageUpdate("linux-cachyos-headers", "7.3.6-1", "7.4.0-1"),
            PackageUpdate("linux-cachyos-nvidia-open", "7.3.6-1", "7.3.8-1"),
        ]
        report = analyze_updates(updates=updates, installed=installed, posture=_base_posture())
        codes = {a.code for a in report.coherence_alerts}
        self.assertIn("KERNEL_MODULE_DESYNC", codes)
        self.assertIn("RUNNING_KERNEL_UPDATE", codes)
        self.assertTrue(report.reboot_required)
        self.assertGreaterEqual(report.overall_risk_level, RiskLevel.HIGH)

    def test_synchronized_kernel_and_nvidia_has_no_desync(self) -> None:
        installed = {
            "linux-cachyos": InstalledPackage("linux-cachyos", "7.3.6-1"),
            "linux-cachyos-nvidia-open": InstalledPackage("linux-cachyos-nvidia-open", "7.3.6-1"),
        }
        updates = [
            PackageUpdate("linux-cachyos", "7.3.6-1", "7.3.8-1"),
            PackageUpdate("linux-cachyos-nvidia-open", "7.3.6-1", "7.3.8-1"),
        ]
        report = analyze_updates(updates=updates, installed=installed, posture=_base_posture())
        codes = {a.code for a in report.coherence_alerts}
        self.assertNotIn("KERNEL_MODULE_DESYNC", codes)
        self.assertIn("RUNNING_KERNEL_UPDATE", codes)

    def test_abi_bump_detects_aur_dependents(self) -> None:
        installed = {
            "python": InstalledPackage("python", "3.14.10-1", required_by=["my-aur-tool"]),
            "my-aur-tool": InstalledPackage("my-aur-tool", "1.0-1", depends_on=["python"], is_foreign=True),
        }
        updates = [PackageUpdate("python", "3.14.10-1", "3.15.0-1")]
        report = analyze_updates(updates=updates, installed=installed, posture=_base_posture())
        codes = {a.code for a in report.coherence_alerts}
        self.assertIn("ABI_AUR_REBUILD", codes)
        self.assertEqual(report.aur_rebuild_candidates, ["my-aur-tool"])

    def test_dkms_missing_headers_alert(self) -> None:
        installed = {
            "linux-cachyos": InstalledPackage("linux-cachyos", "7.3.6-1"),
            "v4l2loopback-dkms": InstalledPackage("v4l2loopback-dkms", "0.13-1"),
        }
        updates = [PackageUpdate("linux-cachyos", "7.3.6-1", "7.3.8-1")]
        report = analyze_updates(
            updates=updates,
            installed=installed,
            posture=_base_posture(dkms=["v4l2loopback-dkms"]),
        )
        codes = {a.code for a in report.coherence_alerts}
        self.assertIn("DKMS_MISSING_HEADERS", codes)

    def test_snapshot_gap_and_downgrade_and_news(self) -> None:
        updates = [
            PackageUpdate("glibc", "2.44-1", "2.45-1"),
            PackageUpdate("zsh", "5.9-5", "5.9-4"),
        ]
        news = [
            NewsAlert(
                source="Arch Linux News",
                title="glibc manual intervention required",
                published="2026-12-10",
                link="https://archlinux.org/news/example",
                matched_packages=["glibc"],
                manual_intervention=True,
                summary="Run pacman -Syu carefully.",
            )
        ]
        report = analyze_updates(
            updates=updates,
            installed={},
            posture=_base_posture(has_snap_pac=False),
            news_alerts=news,
        )
        codes = {a.code for a in report.coherence_alerts}
        self.assertIn("PACKAGE_DOWNGRADE", codes)
        self.assertIn("NO_SNAPSHOT_PROTECTION", codes)
        self.assertIn("NEWS_INTERVENTION", codes)
        self.assertGreater(report.score_breakdown["snapshot_gap"], 0)
        self.assertGreater(report.score_breakdown["news_intervention"], 0)


if __name__ == "__main__":
    unittest.main()
