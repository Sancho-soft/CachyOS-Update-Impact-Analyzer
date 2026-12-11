"""Offscreen Qt6 / PySide6 GUI unit tests."""

from __future__ import annotations

import os
import tempfile
import unittest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from cachyos_impact.analyzer import analyze_updates
from cachyos_impact.gui import HAS_PYSIDE6
from cachyos_impact.history import save_report_history
from cachyos_impact.models import ImpactReport, InstalledPackage, PackageUpdate, SystemPosture

if HAS_PYSIDE6:
    from PySide6.QtWidgets import QApplication
    from cachyos_impact.gui import MainWindow


@unittest.skipUnless(HAS_PYSIDE6, "PySide6 not installed")
class TestQtGui(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._app = QApplication.instance() or QApplication([])

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._app is not None:
            cls._app.processEvents()
        cls._app = None

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.window = MainWindow(history_dir=self._tmp.name, auto_scan=False)

    def tearDown(self) -> None:
        self.window.close()
        self.window.deleteLater()
        if self._app is not None:
            self._app.processEvents()
        del self.window
        self._tmp.cleanup()

    def test_apply_report_structured_views_and_package_inspector(self) -> None:
        installed = {
            "linux-cachyos": InstalledPackage("linux-cachyos", "7.3.6-1"),
            "linux-cachyos-nvidia-open": InstalledPackage("linux-cachyos-nvidia-open", "7.3.6-1"),
        }
        updates = [
            PackageUpdate("linux-cachyos", "7.3.6-1", "7.4.0-1", repo="cachyos-znver4"),
            PackageUpdate("linux-cachyos-nvidia-open", "7.3.6-1", "7.3.8-1", repo="cachyos-znver4"),
            PackageUpdate("mkinitcpio", "40-1", "41-1", repo="core"),
            PackageUpdate("zsh", "5.9-5", "5.9-4", repo="extra"),
        ]
        posture = SystemPosture(
            distro="CachyOS",
            running_kernel="7.3.6-1-cachyos",
            cachyos_tier="znver4",
            installed_kernels=["linux-cachyos"],
            bootloader="grub",
            initramfs="mkinitcpio",
            root_fs="btrfs",
            has_snapper=True,
            has_snap_pac=False,
            pacnew_count=1,
            pacnew_files=["/etc/pacman.conf.pacnew"],
        )
        report = analyze_updates(updates=updates, installed=installed, posture=posture)
        self.window.apply_report(report)

        self.assertIn(report.overall_risk_level.value, self.window.score_badge_lbl.text())
        self.assertEqual(self.window.verdict_meter.value(), report.overall_risk_score)
        self.assertGreaterEqual(self.window._alert_card_count, 1)
        self.assertGreaterEqual(len(self.window._checklist_boxes), 1)
        self.assertIn("Yes", self.window.reboot_val_lbl.text())
        self.assertEqual(self.window.pkg_table.rowCount(), 4)
        self.assertEqual(self.window.pacnew_container.count(), 1)

        # Filter packages and inspect structured details
        self.window.pkg_search_edit.setText("nvidia")
        self.assertEqual(self.window.pkg_table.rowCount(), 1)
        self.window.pkg_table.selectRow(0)
        self.assertIn("linux-cachyos-nvidia-open", self.window.det_name.text())
        self.assertIn("cachyos-znver4", self.window.det_repo.text())

        self.window.pkg_search_edit.clear()
        self.window.pkg_level_combo.setCurrentText("MODERATE")
        self.assertGreaterEqual(self.window.pkg_table.rowCount(), 3)

    def test_doctor_aur_abi_and_history_reload(self) -> None:
        self.window.apply_doctor(
            {
                "posture": {
                    "distro": "CachyOS",
                    "cachyos_tier": "znver4",
                    "running_kernel": "7.3.6-1-cachyos",
                    "bootloader": "grub",
                    "initramfs": "mkinitcpio",
                    "repo_priority": ["cachyos-znver4", "core"],
                    "installed_kernels": ["linux-cachyos"],
                    "has_automatic_snapshots": True,
                },
                "checks": [
                    {"status": "OK", "check": "cachyos_repos", "detail": "Tier=znver4"},
                    {"status": "WARN", "check": "pacnew_files", "detail": "1 file"},
                ],
            }
        )
        self.assertEqual(self.window.doctor_table.rowCount(), 2)
        self.assertIn("znver4", self.window.sidebar_posture_lbl.text())

        self.window.apply_aur_abi(
            {
                "current_python": "3.14",
                "packages_checked": 23,
                "issues": [],
            }
        )
        self.assertIn("23 foreign package(s)", self.window.aur_abi_summary_lbl.text())
        self.assertEqual(self.window.aur_abi_table.rowCount(), 0)

        # Round-trip history persistence & loading
        sample_report = analyze_updates(
            updates=[PackageUpdate("mesa", "3:26.3.1-5", "3:26.3.2-1")],
            installed={},
            posture=SystemPosture(distro="CachyOS", pacnew_count=0, pacnew_files=[]),
        )
        save_report_history(sample_report, history_dir=self._tmp.name)
        self.window.refresh_history()
        self.assertEqual(self.window.history_table.rowCount(), 1)
        self.window.history_table.selectRow(0)
        self.window._open_selected_history()
        self.assertEqual(self.window.pkg_table.rowCount(), 1)
        round_trip = ImpactReport.from_dict(sample_report.to_dict())
        self.assertEqual(round_trip.overall_risk_level, sample_report.overall_risk_level)


if __name__ == "__main__":
    unittest.main()
