"""Native Qt6 / PySide6 desktop application for CachyOS Update Impact Analyzer."""

from __future__ import annotations

import argparse
import json
import sys
import threading
from pathlib import Path
from typing import Any, Sequence

from . import __version__
from .analyzer import analyze_updates
from .aur_abi import scan_foreign_packages
from .formatters import format_html, format_json, format_markdown
from .history import list_report_history, save_report_history
from .hooks import scan_alpm_hooks
from .models import ImpactReport, PackageImpact, RiskLevel
from .news import collect_news_alerts
from .pacman import (
    enrich_with_sync_metadata,
    fetch_pending_updates,
    get_repo_priority,
    load_installed_packages,
    parse_update_lines,
)
from .system_info import build_doctor_report, collect_system_posture

try:
    from PySide6.QtCore import Qt, QThread, Signal
    from PySide6.QtGui import QAction, QColor, QKeySequence
    from PySide6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QFileDialog,
        QFormLayout,
        QFrame,
        QGridLayout,
        QHBoxLayout,
        QHeaderView,
        QLabel,
        QLineEdit,
        QLayout,
        QMainWindow,
        QMessageBox,
        QProgressBar,
        QPushButton,
        QScrollArea,
        QSplitter,
        QStackedWidget,
        QTableWidget,
        QTableWidgetItem,
        QVBoxLayout,
        QWidget,
    )

    HAS_PYSIDE6 = True
except ImportError:  # pragma: no cover - covered in environments without PySide6
    HAS_PYSIDE6 = False


_LEVEL_HEX: dict[str, str] = {
    "LOW": "#2e8b57",
    "MODERATE": "#c68b2c",
    "HIGH": "#d97236",
    "CRITICAL": "#c94a4a",
}

_STATUS_HEX: dict[str, str] = {
    "OK": "#2e8b57",
    "WARN": "#c68b2c",
    "INFO": "#4c8eda",
}

_BREEZE_CACHY_QSS = """
QMainWindow, QWidget {
    background-color: #171a1f;
    color: #e4e8ee;
    font-family: "Noto Sans", "Inter", "Segoe UI", sans-serif;
    font-size: 13px;
}
QMenuBar {
    background-color: #13161b;
    color: #e4e8ee;
    border-bottom: 1px solid #2b313c;
    padding: 2px 6px;
}
QMenuBar::item {
    padding: 5px 10px;
    border-radius: 4px;
}
QMenuBar::item:selected {
    background-color: #252b34;
}
QMenu {
    background-color: #1e2229;
    color: #e4e8ee;
    border: 1px solid #2b313c;
}
QMenu::item:selected {
    background-color: #239b8e;
    color: #ffffff;
}
QFrame#Sidebar {
    background-color: #13161b;
    border-right: 1px solid #2b313c;
}
QFrame#TopToolbar {
    background-color: #171a1f;
    border-bottom: 1px solid #2b313c;
}
QFrame#Card {
    background-color: #1e2229;
    border: 1px solid #2b313c;
    border-radius: 6px;
}
QFrame#SubPanel {
    background-color: #171a1f;
    border: 1px solid #2b313c;
    border-radius: 6px;
}
QLabel#BrandTitle {
    font-size: 15px;
    font-weight: 700;
    color: #e4e8ee;
}
QLabel#BrandSub {
    font-size: 11px;
    color: #8e97a4;
}
QLabel#ViewTitle {
    font-size: 16px;
    font-weight: 700;
    color: #e4e8ee;
}
QLabel#SectionTitle {
    font-size: 13px;
    font-weight: 700;
    color: #e4e8ee;
}
QLabel#MutedText {
    color: #8e97a4;
    font-size: 12px;
}
QPushButton#NavBtn {
    background-color: transparent;
    color: #9aa3b0;
    border: none;
    border-radius: 6px;
    padding: 9px 12px;
    text-align: left;
    font-weight: 600;
}
QPushButton#NavBtn:hover {
    background-color: #1e2229;
    color: #e4e8ee;
}
QPushButton#NavBtn[active="true"] {
    background-color: #232a34;
    color: #ffffff;
    border-left: 3px solid #239b8e;
}
QPushButton {
    background-color: #252a33;
    color: #e4e8ee;
    border: 1px solid #353c48;
    border-radius: 6px;
    padding: 6px 12px;
    font-weight: 600;
}
QPushButton:hover {
    border-color: #239b8e;
    background-color: #2a303a;
}
QPushButton:disabled {
    color: #636b76;
    background-color: #1a1e24;
    border-color: #252a33;
}
QPushButton#PrimaryBtn {
    background-color: #239b8e;
    color: #ffffff;
    border: 1px solid #239b8e;
}
QPushButton#PrimaryBtn:hover {
    background-color: #2bb3a4;
    border-color: #2bb3a4;
}
QPushButton#SmallCopyBtn {
    padding: 4px 9px;
    font-size: 11px;
}
QLineEdit, QComboBox {
    background-color: #13161b;
    color: #e4e8ee;
    border: 1px solid #2b313c;
    border-radius: 6px;
    padding: 6px 9px;
}
QLineEdit:focus, QComboBox:focus {
    border-color: #239b8e;
}
QCheckBox {
    color: #c5ccd6;
    spacing: 6px;
}
QTableWidget {
    background-color: #1e2229;
    alternate-background-color: #1a1e24;
    gridline-color: #2b313c;
    border: 1px solid #2b313c;
    border-radius: 6px;
    selection-background-color: #274449;
    selection-color: #ffffff;
}
QHeaderView::section {
    background-color: #171a1f;
    color: #8e97a4;
    padding: 7px 8px;
    border: none;
    border-bottom: 1px solid #2b313c;
    font-weight: 600;
    font-size: 12px;
}
QProgressBar {
    background-color: #13161b;
    border: 1px solid #2b313c;
    border-radius: 4px;
    height: 8px;
    text-align: center;
}
QProgressBar::chunk {
    background-color: #239b8e;
    border-radius: 3px;
}
QScrollArea {
    border: none;
    background-color: transparent;
}
QStatusBar {
    background-color: #13161b;
    color: #8e97a4;
    border-top: 1px solid #2b313c;
}
"""


def _verdict_title(level: RiskLevel) -> str:
    if level == RiskLevel.CRITICAL:
        return "Hold upgrade — resolve critical issues first"
    if level == RiskLevel.HIGH:
        return "Proceed with caution — review alerts and plan a reboot"
    if level == RiskLevel.MODERATE:
        return "Safe to update — minor follow-up actions noted"
    return "System ready — routine rolling update"


def _clear_layout(layout: QLayout) -> None:
    while layout.count():
        item = layout.takeAt(0)
        widget = item.widget()
        child_layout = item.layout()
        if widget is not None:
            widget.deleteLater()
        elif child_layout is not None:
            _clear_layout(child_layout)


if HAS_PYSIDE6:

    class ScanWorker(QThread):
        """Runs system update analysis or file-based update inspection off the UI thread."""

        finished_report = Signal(object)
        failed = Signal(str)

        def __init__(
            self,
            *,
            offline: bool = False,
            include_aur: bool = False,
            fetch_news: bool = False,
            save_history: bool = False,
            history_dir: str | None = None,
            input_file: str | None = None,
        ) -> None:
            super().__init__()
            self._offline = offline
            self._include_aur = include_aur
            self._fetch_news = fetch_news
            self._save_history = save_history
            self._history_dir = history_dir
            self._input_file = input_file

        def run(self) -> None:
            try:
                warnings: list[str] = []
                repo_priority = get_repo_priority()
                installed = load_installed_packages()
                posture = collect_system_posture(installed, repo_priority)

                if self._input_file:
                    raw = Path(self._input_file).read_text(encoding="utf-8", errors="replace")
                    updates = parse_update_lines(raw)
                    data_source = f"file:{self._input_file}"
                else:
                    updates, data_source, fetch_warnings = fetch_pending_updates(
                        offline=self._offline,
                        include_aur=self._include_aur,
                    )
                    warnings.extend(fetch_warnings)
                    enrich_with_sync_metadata(updates, repo_priority)

                updated_names = [u.name for u in updates]
                hook_matches = scan_alpm_hooks(updated_names)
                news_alerts, news_warnings = collect_news_alerts(
                    updated_packages=updated_names,
                    fetch_news=self._fetch_news,
                )
                warnings.extend(news_warnings)

                report = analyze_updates(
                    updates=updates,
                    installed=installed,
                    posture=posture,
                    hook_matches=hook_matches,
                    news_alerts=news_alerts,
                    data_source=data_source,
                    warnings=warnings,
                )
                if self._save_history:
                    save_report_history(report, history_dir=self._history_dir)
                self.finished_report.emit(report)
            except Exception as exc:  # noqa: BLE001
                self.failed.emit(str(exc))

    class DoctorWorker(QThread):
        finished_doctor = Signal(dict)
        failed = Signal(str)

        def run(self) -> None:
            try:
                repo_priority = get_repo_priority()
                installed = load_installed_packages()
                posture = collect_system_posture(installed, repo_priority)
                self.finished_doctor.emit(build_doctor_report(installed, posture))
            except Exception as exc:  # noqa: BLE001
                self.failed.emit(str(exc))

    class AurAbiWorker(QThread):
        finished_abi = Signal(dict)
        failed = Signal(str)

        def run(self) -> None:
            try:
                self.finished_abi.emit(scan_foreign_packages())
            except Exception as exc:  # noqa: BLE001
                self.failed.emit(str(exc))

    class NumericTableItem(QTableWidgetItem):
        """QTableWidgetItem sorting numerically by integer value."""

        def __init__(self, text: str, numeric_value: int) -> None:
            super().__init__(text)
            self._numeric_value = numeric_value

        def __lt__(self, other: QTableWidgetItem) -> bool:
            if isinstance(other, NumericTableItem):
                return self._numeric_value < other._numeric_value
            return super().__lt__(other)

    class MainWindow(QMainWindow):
        """Main native Qt6 application window."""

        _VIEW_TITLES = (
            "Overview",
            "Pending Packages",
            "Hooks & Configs",
            "System Health",
            "Audit History",
        )

        def __init__(
            self,
            history_dir: str | None = None,
            offline_default: bool = False,
            auto_scan: bool = True,
        ) -> None:
            super().__init__()
            self._history_dir = history_dir
            self._lock = threading.Lock()
            self._latest_report: ImpactReport | None = None
            self._workers: list[QThread] = []
            self._current_impacts: list[PackageImpact] = []
            self._alert_card_count = 0
            self._checklist_boxes: list[QCheckBox] = []

            self.setWindowTitle("CachyOS Update Impact Analyzer")
            self.resize(1260, 820)
            self.setStyleSheet(_BREEZE_CACHY_QSS)

            self._build_menus()
            self._build_shell(offline_default=offline_default)
            self.refresh_history()

            if auto_scan:
                self.start_doctor_refresh()
                self.start_scan()

        def _build_menus(self) -> None:
            menubar = self.menuBar()

            file_menu = menubar.addMenu("&File")
            open_act = QAction("Open Update List...", self)
            open_act.setShortcut(QKeySequence.StandardKey.Open)
            open_act.triggered.connect(self._open_update_file)
            file_menu.addAction(open_act)

            file_menu.addSeparator()
            exp_html = QAction("Export HTML Report...", self)
            exp_html.triggered.connect(lambda: self._export_report("html"))
            exp_md = QAction("Export Markdown Report...", self)
            exp_md.triggered.connect(lambda: self._export_report("md"))
            exp_json = QAction("Export JSON Report...", self)
            exp_json.triggered.connect(lambda: self._export_report("json"))
            file_menu.addActions([exp_html, exp_md, exp_json])

            file_menu.addSeparator()
            quit_act = QAction("Quit", self)
            quit_act.setShortcut(QKeySequence.StandardKey.Quit)
            quit_act.triggered.connect(self.close)
            file_menu.addAction(quit_act)

            scan_menu = menubar.addMenu("&Scan")
            scan_act = QAction("Check Updates", self)
            scan_act.setShortcut(QKeySequence("F5"))
            scan_act.triggered.connect(self.start_scan)
            doc_act = QAction("Refresh System Health", self)
            doc_act.triggered.connect(self.start_doctor_refresh)
            abi_act = QAction("Scan Foreign / AUR ABI", self)
            abi_act.triggered.connect(self.start_aur_abi_scan)
            scan_menu.addActions([scan_act, doc_act, abi_act])

            help_menu = menubar.addMenu("&Help")
            about_act = QAction("About", self)
            about_act.triggered.connect(self._show_about)
            help_menu.addAction(about_act)

        def _build_shell(self, offline_default: bool = False) -> None:
            central = QWidget()
            shell_layout = QHBoxLayout(central)
            shell_layout.setContentsMargins(0, 0, 0, 0)
            shell_layout.setSpacing(0)

            # Left navigation rail
            sidebar = QFrame()
            sidebar.setObjectName("Sidebar")
            sidebar.setFixedWidth(216)
            sb_layout = QVBoxLayout(sidebar)
            sb_layout.setContentsMargins(14, 16, 14, 14)
            sb_layout.setSpacing(6)

            brand_lbl = QLabel("CachyOS Impact")
            brand_lbl.setObjectName("BrandTitle")
            sub_lbl = QLabel("Pre-flight Update Analyzer")
            sub_lbl.setObjectName("BrandSub")
            sb_layout.addWidget(brand_lbl)
            sb_layout.addWidget(sub_lbl)
            sb_layout.addSpacing(12)

            self._nav_buttons: list[QPushButton] = []
            for idx, title in enumerate(self._VIEW_TITLES):
                btn = QPushButton(title)
                btn.setObjectName("NavBtn")
                btn.setProperty("active", idx == 0)
                btn.clicked.connect(lambda _chk=False, i=idx: self.switch_view(i))
                sb_layout.addWidget(btn)
                self._nav_buttons.append(btn)

            sb_layout.addStretch(1)

            self.chk_save = QCheckBox("Save scan history")
            self.chk_save.setChecked(True)
            sb_layout.addWidget(self.chk_save)
            sb_layout.addSpacing(6)

            posture_card = QFrame()
            posture_card.setObjectName("SubPanel")
            pc_v = QVBoxLayout(posture_card)
            pc_v.setContentsMargins(10, 10, 10, 10)
            pc_v.setSpacing(4)
            pc_hdr = QLabel("Host Posture")
            pc_hdr.setStyleSheet("font-size: 11px; font-weight: 700; color: #8e97a4;")
            self.sidebar_posture_lbl = QLabel("Inspecting host...")
            self.sidebar_posture_lbl.setWordWrap(True)
            self.sidebar_posture_lbl.setStyleSheet("font-size: 12px; color: #c5ccd6;")
            pc_v.addWidget(pc_hdr)
            pc_v.addWidget(self.sidebar_posture_lbl)
            sb_layout.addWidget(posture_card)

            shell_layout.addWidget(sidebar)

            # Right main area
            main_col = QWidget()
            main_v = QVBoxLayout(main_col)
            main_v.setContentsMargins(0, 0, 0, 0)
            main_v.setSpacing(0)

            toolbar = QFrame()
            toolbar.setObjectName("TopToolbar")
            tb_h = QHBoxLayout(toolbar)
            tb_h.setContentsMargins(18, 10, 18, 10)
            tb_h.setSpacing(12)

            self.view_title_lbl = QLabel("Overview")
            self.view_title_lbl.setObjectName("ViewTitle")
            tb_h.addWidget(self.view_title_lbl)
            tb_h.addStretch(1)

            self.chk_offline = QCheckBox("Offline (local DB)")
            self.chk_offline.setChecked(offline_default)
            self.chk_aur = QCheckBox("Include AUR")
            self.chk_news = QCheckBox("Arch News")

            self.check_updates_btn = QPushButton("Check Updates")
            self.check_updates_btn.setObjectName("PrimaryBtn")
            self.check_updates_btn.clicked.connect(self.start_scan)

            tb_h.addWidget(self.chk_offline)
            tb_h.addWidget(self.chk_aur)
            tb_h.addWidget(self.chk_news)
            tb_h.addWidget(self.check_updates_btn)
            main_v.addWidget(toolbar)

            self.stack = QStackedWidget()
            self.stack.addWidget(self._build_overview_view())
            self.stack.addWidget(self._build_packages_view())
            self.stack.addWidget(self._build_hooks_configs_view())
            self.stack.addWidget(self._build_health_view())
            self.stack.addWidget(self._build_history_view())
            main_v.addWidget(self.stack, 1)

            shell_layout.addWidget(main_col, 1)
            self.setCentralWidget(central)
            self.statusBar().showMessage("Ready (read-only analysis).")

        def _make_card(self, title: str = "") -> tuple[QFrame, QVBoxLayout]:
            card = QFrame()
            card.setObjectName("Card")
            v = QVBoxLayout(card)
            v.setContentsMargins(16, 14, 16, 14)
            v.setSpacing(10)
            if title:
                lbl = QLabel(title)
                lbl.setObjectName("SectionTitle")
                v.addWidget(lbl)
            return card, v

        def _build_overview_view(self) -> QWidget:
            scroll = QScrollArea()
            scroll.setWidgetResizable(True)
            content = QWidget()
            layout = QVBoxLayout(content)
            layout.setContentsMargins(18, 16, 18, 18)
            layout.setSpacing(14)

            # Verdict banner card
            verdict_card, verdict_v = self._make_card()
            top_row = QHBoxLayout()
            self.score_badge_lbl = QLabel("-- / 100")
            self.score_badge_lbl.setStyleSheet(
                "padding: 5px 12px; border-radius: 5px; font-weight: 700; "
                "font-size: 13px; background-color: #252a33; color: #e4e8ee;"
            )
            self.verdict_title_lbl = QLabel("Checking pending system updates...")
            self.verdict_title_lbl.setStyleSheet("font-size: 15px; font-weight: 700;")
            self.verdict_meta_lbl = QLabel("")
            self.verdict_meta_lbl.setObjectName("MutedText")
            top_row.addWidget(self.score_badge_lbl)
            top_row.addSpacing(8)
            top_row.addWidget(self.verdict_title_lbl)
            top_row.addStretch(1)
            top_row.addWidget(self.verdict_meta_lbl)
            verdict_v.addLayout(top_row)

            self.verdict_meter = QProgressBar()
            self.verdict_meter.setRange(0, 100)
            self.verdict_meter.setValue(0)
            self.verdict_meter.setTextVisible(False)
            verdict_v.addWidget(self.verdict_meter)

            self.breakdown_row_layout = QHBoxLayout()
            self.breakdown_row_layout.setSpacing(12)
            self.breakdown_pills: dict[str, QLabel] = {}
            for key, label in (
                ("max_package_risk", "Max Package"),
                ("coherence_alerts", "Coherence"),
                ("critical_volume", "Volume"),
                ("snapshot_gap", "Snapshots"),
                ("news_intervention", "News"),
            ):
                pill = QLabel(f"{label}: +0")
                pill.setObjectName("MutedText")
                self.breakdown_row_layout.addWidget(pill)
                self.breakdown_pills[key] = pill
            self.breakdown_row_layout.addStretch(1)
            verdict_v.addLayout(self.breakdown_row_layout)
            layout.addWidget(verdict_card)

            # Safety Alerts & Advisories
            alerts_card, alerts_v = self._make_card("Safety Alerts & Advisories")
            self.alerts_container = QVBoxLayout()
            self.alerts_container.setSpacing(8)
            alerts_v.addLayout(self.alerts_container)
            layout.addWidget(alerts_card)

            # Two-column lower section
            cols = QHBoxLayout()
            cols.setSpacing(14)

            left_col = QVBoxLayout()
            left_col.setSpacing(14)

            chk_card, chk_v = self._make_card("Pre-Update & Post-Update Checklist")
            self.checklist_container = QVBoxLayout()
            self.checklist_container.setSpacing(6)
            chk_v.addLayout(self.checklist_container)
            left_col.addWidget(chk_card)

            cmd_card, cmd_v = self._make_card("Recommended Commands")
            self.commands_container = QVBoxLayout()
            self.commands_container.setSpacing(6)
            cmd_v.addLayout(self.commands_container)
            left_col.addWidget(cmd_card)
            left_col.addStretch(1)

            right_col = QVBoxLayout()
            right_col.setSpacing(14)

            cat_card, cat_v = self._make_card("Category Impact Breakdown")
            self.severity_summary_lbl = QLabel("No scan data yet.")
            self.severity_summary_lbl.setObjectName("MutedText")
            cat_v.addWidget(self.severity_summary_lbl)
            self.category_bars_container = QVBoxLayout()
            self.category_bars_container.setSpacing(7)
            cat_v.addLayout(self.category_bars_container)
            right_col.addWidget(cat_card)

            restart_card, restart_v = self._make_card("Restart & Service Impact")
            restart_form = QFormLayout()
            restart_form.setSpacing(6)
            self.reboot_val_lbl = QLabel("--")
            self.session_val_lbl = QLabel("--")
            self.services_val_lbl = QLabel("--")
            self.services_val_lbl.setWordWrap(True)
            self.aur_rebuilds_val_lbl = QLabel("--")
            self.aur_rebuilds_val_lbl.setWordWrap(True)
            restart_form.addRow("Reboot required:", self.reboot_val_lbl)
            restart_form.addRow("Session restart:", self.session_val_lbl)
            restart_form.addRow("Systemd services:", self.services_val_lbl)
            restart_form.addRow("AUR rebuilds:", self.aur_rebuilds_val_lbl)
            restart_v.addLayout(restart_form)
            right_col.addWidget(restart_card)
            right_col.addStretch(1)

            cols.addLayout(left_col, 1)
            cols.addLayout(right_col, 1)
            layout.addLayout(cols)
            layout.addStretch(1)

            scroll.setWidget(content)
            return scroll

        def _build_packages_view(self) -> QWidget:
            panel = QWidget()
            layout = QVBoxLayout(panel)
            layout.setContentsMargins(18, 14, 18, 16)
            layout.setSpacing(10)

            filter_bar = QHBoxLayout()
            self.pkg_search_edit = QLineEdit()
            self.pkg_search_edit.setPlaceholderText("Filter by package name, version, or reason...")
            self.pkg_search_edit.textChanged.connect(self._filter_packages_table)

            self.pkg_level_combo = QComboBox()
            self.pkg_level_combo.addItems(["ALL", "CRITICAL", "HIGH", "MODERATE", "LOW"])
            self.pkg_level_combo.currentTextChanged.connect(self._filter_packages_table)

            self.pkg_cat_combo = QComboBox()
            self.pkg_cat_combo.addItem("All categories", "ALL")
            self.pkg_cat_combo.currentIndexChanged.connect(self._filter_packages_table)

            self.pkg_chg_combo = QComboBox()
            self.pkg_chg_combo.addItem("All changes", "ALL")
            self.pkg_chg_combo.currentIndexChanged.connect(self._filter_packages_table)

            self.pkg_shown_lbl = QLabel("0 packages")
            self.pkg_shown_lbl.setObjectName("MutedText")

            filter_bar.addWidget(self.pkg_search_edit, 2)
            filter_bar.addWidget(self.pkg_level_combo)
            filter_bar.addWidget(self.pkg_cat_combo)
            filter_bar.addWidget(self.pkg_chg_combo)
            filter_bar.addWidget(self.pkg_shown_lbl)
            layout.addLayout(filter_bar)

            splitter = QSplitter(Qt.Orientation.Horizontal)
            self.pkg_table = QTableWidget(0, 7)
            self.pkg_table.setHorizontalHeaderLabels(
                ["Risk", "Score", "Package", "Transition", "Change", "Repo", "Categories"]
            )
            self.pkg_table.setAlternatingRowColors(True)
            self.pkg_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            self.pkg_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            self.pkg_table.setSortingEnabled(True)
            self.pkg_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            self.pkg_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
            self.pkg_table.itemSelectionChanged.connect(self._on_package_selected)
            splitter.addWidget(self.pkg_table)

            detail_card, detail_v = self._make_card("Package Details")
            detail_card.setMinimumWidth(330)
            detail_form = QFormLayout()
            detail_form.setSpacing(6)
            self.det_name = QLabel("--")
            self.det_name.setStyleSheet("font-weight: 700;")
            self.det_trans = QLabel("--")
            self.det_trans.setWordWrap(True)
            self.det_repo = QLabel("--")
            self.det_cats = QLabel("--")
            self.det_cats.setWordWrap(True)
            self.det_revdeps = QLabel("--")
            self.det_aur = QLabel("--")
            self.det_aur.setWordWrap(True)
            self.det_restart = QLabel("--")
            detail_form.addRow("Package:", self.det_name)
            detail_form.addRow("Version:", self.det_trans)
            detail_form.addRow("Repository:", self.det_repo)
            detail_form.addRow("Categories:", self.det_cats)
            detail_form.addRow("Reverse deps:", self.det_revdeps)
            detail_form.addRow("AUR dependents:", self.det_aur)
            detail_form.addRow("Restart impact:", self.det_restart)
            detail_v.addLayout(detail_form)

            reasons_hdr = QLabel("Risk Factors")
            reasons_hdr.setStyleSheet("font-weight: 700; margin-top: 6px;")
            detail_v.addWidget(reasons_hdr)
            self.det_reasons_layout = QVBoxLayout()
            self.det_reasons_layout.setSpacing(4)
            detail_v.addLayout(self.det_reasons_layout)
            detail_v.addStretch(1)

            splitter.addWidget(detail_card)
            splitter.setStretchFactor(0, 3)
            splitter.setStretchFactor(1, 1)
            layout.addWidget(splitter, 1)
            return panel

        def _build_hooks_configs_view(self) -> QWidget:
            panel = QWidget()
            layout = QVBoxLayout(panel)
            layout.setContentsMargins(18, 16, 18, 18)
            layout.setSpacing(14)

            hooks_card, hooks_v = self._make_card("ALPM Transaction Hooks Expected to Fire")
            self.hooks_table = QTableWidget(0, 4)
            self.hooks_table.setHorizontalHeaderLabels(["When", "Hook", "Description", "Matched Packages"])
            self.hooks_table.setAlternatingRowColors(True)
            self.hooks_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            self.hooks_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            self.hooks_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            hooks_v.addWidget(self.hooks_table)
            layout.addWidget(hooks_card, 2)

            bot = QHBoxLayout()
            bot.setSpacing(14)

            pacnew_card, pacnew_v = self._make_card()
            pacnew_hdr = QHBoxLayout()
            pn_lbl = QLabel("Pending .pacnew / .pacsave Files")
            pn_lbl.setObjectName("SectionTitle")
            self.copy_pacdiff_btn = QPushButton("Copy pacdiff Command")
            self.copy_pacdiff_btn.setObjectName("SmallCopyBtn")
            self.copy_pacdiff_btn.clicked.connect(lambda: self._copy_text("sudo DIFFPROG=vimdiff pacdiff"))
            pacnew_hdr.addWidget(pn_lbl)
            pacnew_hdr.addStretch(1)
            pacnew_hdr.addWidget(self.copy_pacdiff_btn)
            pacnew_v.addLayout(pacnew_hdr)
            self.pacnew_container = QVBoxLayout()
            self.pacnew_container.setSpacing(4)
            pacnew_v.addLayout(self.pacnew_container)
            pacnew_v.addStretch(1)
            bot.addWidget(pacnew_card, 1)

            news_card, news_v = self._make_card("Arch Linux News Advisories")
            self.news_container = QVBoxLayout()
            self.news_container.setSpacing(6)
            news_v.addLayout(self.news_container)
            news_v.addStretch(1)
            bot.addWidget(news_card, 1)

            layout.addLayout(bot, 1)
            return panel

        def _build_health_view(self) -> QWidget:
            panel = QWidget()
            layout = QVBoxLayout(panel)
            layout.setContentsMargins(18, 16, 18, 18)
            layout.setSpacing(14)

            posture_card, posture_v = self._make_card("Host System Posture")
            posture_grid = QGridLayout()
            posture_grid.setSpacing(10)
            self.health_posture_labels: dict[str, QLabel] = {}
            fields = [
                ("distro", "Distribution & Tier"),
                ("kernels", "Kernels"),
                ("boot", "Bootloader & Initramfs"),
                ("snapshots", "Snapshot Protection"),
                ("repos", "Repository Priority"),
            ]
            for idx, (key, title) in enumerate(fields):
                box = QFrame()
                box.setObjectName("SubPanel")
                bv = QVBoxLayout(box)
                bv.setContentsMargins(10, 8, 10, 8)
                t_lbl = QLabel(title)
                t_lbl.setObjectName("MutedText")
                v_lbl = QLabel("--")
                v_lbl.setWordWrap(True)
                bv.addWidget(t_lbl)
                bv.addWidget(v_lbl)
                posture_grid.addWidget(box, 0, idx)
                self.health_posture_labels[key] = v_lbl
            posture_v.addLayout(posture_grid)
            layout.addWidget(posture_card)

            doc_card, doc_v = self._make_card()
            doc_hdr = QHBoxLayout()
            doc_lbl = QLabel("Update Readiness Checks")
            doc_lbl.setObjectName("SectionTitle")
            self.refresh_doctor_btn = QPushButton("Refresh")
            self.refresh_doctor_btn.clicked.connect(self.start_doctor_refresh)
            doc_hdr.addWidget(doc_lbl)
            doc_hdr.addStretch(1)
            doc_hdr.addWidget(self.refresh_doctor_btn)
            doc_v.addLayout(doc_hdr)

            self.doctor_table = QTableWidget(0, 3)
            self.doctor_table.setHorizontalHeaderLabels(["Status", "Check", "Detail"])
            self.doctor_table.setAlternatingRowColors(True)
            self.doctor_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            self.doctor_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            self.doctor_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            doc_v.addWidget(self.doctor_table)
            layout.addWidget(doc_card, 1)

            abi_card, abi_v = self._make_card()
            abi_hdr = QHBoxLayout()
            abi_lbl = QLabel("Foreign / AUR ABI Integrity")
            abi_lbl.setObjectName("SectionTitle")
            self.aur_abi_summary_lbl = QLabel("Scan installed AUR/foreign packages for broken .so links or stale Python paths.")
            self.aur_abi_summary_lbl.setObjectName("MutedText")
            self.scan_aur_abi_btn = QPushButton("Scan Installed AUR Packages")
            self.scan_aur_abi_btn.setObjectName("PrimaryBtn")
            self.scan_aur_abi_btn.clicked.connect(self.start_aur_abi_scan)
            abi_hdr.addWidget(abi_lbl)
            abi_hdr.addSpacing(10)
            abi_hdr.addWidget(self.aur_abi_summary_lbl, 1)
            abi_hdr.addWidget(self.scan_aur_abi_btn)
            abi_v.addLayout(abi_hdr)

            self.aur_abi_table = QTableWidget(0, 3)
            self.aur_abi_table.setHorizontalHeaderLabels(["Package", "Missing Shared Libraries", "Stale Python Versions"])
            self.aur_abi_table.setAlternatingRowColors(True)
            self.aur_abi_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            self.aur_abi_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            self.aur_abi_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            abi_v.addWidget(self.aur_abi_table)
            layout.addWidget(abi_card, 1)
            return panel

        def _build_history_view(self) -> QWidget:
            panel = QWidget()
            layout = QVBoxLayout(panel)
            layout.setContentsMargins(18, 16, 18, 18)
            layout.setSpacing(12)

            hist_card, hist_v = self._make_card()
            hdr = QHBoxLayout()
            lbl = QLabel("Saved Pre-Flight Audit History (double-click any entry to inspect)")
            lbl.setObjectName("SectionTitle")
            self.open_hist_btn = QPushButton("Open Selected Audit")
            self.open_hist_btn.clicked.connect(self._open_selected_history)
            self.refresh_hist_btn = QPushButton("Refresh")
            self.refresh_hist_btn.clicked.connect(self.refresh_history)
            hdr.addWidget(lbl)
            hdr.addStretch(1)
            hdr.addWidget(self.open_hist_btn)
            hdr.addWidget(self.refresh_hist_btn)
            hist_v.addLayout(hdr)

            self.history_table = QTableWidget(0, 5)
            self.history_table.setHorizontalHeaderLabels(["Timestamp", "Risk", "Score", "Updates", "Source"])
            self.history_table.setAlternatingRowColors(True)
            self.history_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
            self.history_table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
            self.history_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
            self.history_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
            self.history_table.itemDoubleClicked.connect(lambda _item: self._open_selected_history())
            hist_v.addWidget(self.history_table, 1)
            layout.addWidget(hist_card, 1)
            return panel

        def switch_view(self, index: int) -> None:
            self.stack.setCurrentIndex(index)
            self.view_title_lbl.setText(self._VIEW_TITLES[index])
            for i, btn in enumerate(self._nav_buttons):
                btn.setProperty("active", i == index)
                btn.style().unpolish(btn)
                btn.style().polish(btn)

        def _launch_worker(self, worker: QThread) -> None:
            self._workers.append(worker)
            worker.finished.connect(lambda: self._cleanup_worker(worker))
            worker.start()

        def _cleanup_worker(self, worker: QThread) -> None:
            if worker in self._workers:
                self._workers.remove(worker)

        def start_scan(self, input_file: str | None = None) -> None:
            self.check_updates_btn.setEnabled(False)
            self.check_updates_btn.setText("Checking...")
            self.statusBar().showMessage("Inspecting pending updates and ALPM hooks...")
            worker = ScanWorker(
                offline=self.chk_offline.isChecked(),
                include_aur=self.chk_aur.isChecked(),
                fetch_news=self.chk_news.isChecked(),
                save_history=self.chk_save.isChecked(),
                history_dir=self._history_dir,
                input_file=input_file,
            )
            worker.finished_report.connect(self._on_scan_finished)
            worker.failed.connect(self._on_scan_failed)
            self._launch_worker(worker)

        def _on_scan_finished(self, report: ImpactReport) -> None:
            self.check_updates_btn.setEnabled(True)
            self.check_updates_btn.setText("Check Updates")
            self.apply_report(report)
            self.refresh_history()
            self.statusBar().showMessage(
                f"Audit complete: {report.overall_risk_level.value} ({report.overall_risk_score}/100) · {report.total_packages} updates"
            )

        def _on_scan_failed(self, err: str) -> None:
            self.check_updates_btn.setEnabled(True)
            self.check_updates_btn.setText("Check Updates")
            self.statusBar().showMessage(f"Scan error: {err}")
            QMessageBox.warning(self, "Update Check Failed", err)

        def apply_report(self, report: ImpactReport) -> None:
            """Populate all views with the given ImpactReport."""
            with self._lock:
                self._latest_report = report

            p = report.system_posture
            snap_state = "Snapper active" if p.has_automatic_snapshots else "No auto snapshots"
            self.sidebar_posture_lbl.setText(
                f"{p.distro} ({p.cachyos_tier})\n"
                f"Kernel: {p.running_kernel}\n"
                f"Boot: {p.bootloader} / {p.initramfs}\n"
                f"{snap_state}"
            )

            lvl = report.overall_risk_level
            lvl_hex = _LEVEL_HEX.get(lvl.value, "#239b8e")
            self.score_badge_lbl.setText(f"{report.overall_risk_score} / 100 · {lvl.value}")
            self.score_badge_lbl.setStyleSheet(
                f"padding: 5px 12px; border-radius: 5px; font-weight: 700; font-size: 13px; "
                f"background-color: {lvl_hex}; color: #ffffff;"
            )
            self.verdict_title_lbl.setText(_verdict_title(lvl))

            reboot_txt = "Reboot required" if report.reboot_required else "No reboot required"
            self.verdict_meta_lbl.setText(
                f"{report.total_packages} pending updates · {reboot_txt} · {snap_state} · {report.data_source}"
            )
            self.verdict_meter.setValue(report.overall_risk_score)
            self.verdict_meter.setStyleSheet(
                f"QProgressBar::chunk {{ background-color: {lvl_hex}; border-radius: 3px; }}"
            )

            pill_labels = {
                "max_package_risk": "Max Package",
                "coherence_alerts": "Coherence",
                "critical_volume": "Volume",
                "snapshot_gap": "Snapshots",
                "news_intervention": "News",
            }
            for key, label in pill_labels.items():
                val = int(report.score_breakdown.get(key, 0))
                self.breakdown_pills[key].setText(f"{label}: +{val}")

            # Structured Alert Cards
            _clear_layout(self.alerts_container)
            self._alert_card_count = len(report.coherence_alerts)
            if not report.coherence_alerts:
                empty_lbl = QLabel("No coherence hazards or system warnings detected.")
                empty_lbl.setObjectName("MutedText")
                self.alerts_container.addWidget(empty_lbl)
            else:
                for alert in report.coherence_alerts:
                    sev_hex = _LEVEL_HEX.get(alert.severity.value, "#8e97a4")
                    card = QFrame()
                    card.setObjectName("SubPanel")
                    card.setStyleSheet(
                        f"QFrame#SubPanel {{ background-color: #171a1f; border: 1px solid #2b313c; "
                        f"border-left: 3px solid {sev_hex}; border-radius: 5px; }}"
                    )
                    cv = QVBoxLayout(card)
                    cv.setContentsMargins(12, 10, 12, 10)
                    cv.setSpacing(4)

                    head = QHBoxLayout()
                    sev_pill = QLabel(alert.severity.value)
                    sev_pill.setStyleSheet(
                        f"padding: 1px 7px; border-radius: 4px; font-size: 11px; font-weight: 700; "
                        f"background-color: {sev_hex}; color: #ffffff;"
                    )
                    title_lbl = QLabel(alert.title)
                    title_lbl.setStyleSheet("font-weight: 700;")
                    code_lbl = QLabel(alert.code)
                    code_lbl.setObjectName("MutedText")
                    head.addWidget(sev_pill)
                    head.addSpacing(6)
                    head.addWidget(title_lbl)
                    head.addStretch(1)
                    head.addWidget(code_lbl)
                    cv.addLayout(head)

                    det_lbl = QLabel(alert.details)
                    det_lbl.setWordWrap(True)
                    det_lbl.setStyleSheet("color: #c5ccd6; font-size: 12px;")
                    cv.addWidget(det_lbl)

                    if alert.remediation:
                        rem_row = QHBoxLayout()
                        rem_lbl = QLabel(f"Action: {alert.remediation}")
                        rem_lbl.setWordWrap(True)
                        rem_lbl.setObjectName("MutedText")
                        rem_row.addWidget(rem_lbl, 1)
                        copy_btn = QPushButton("Copy")
                        copy_btn.setObjectName("SmallCopyBtn")
                        copy_btn.clicked.connect(lambda _c=False, t=alert.remediation: self._copy_text(t))
                        rem_row.addWidget(copy_btn)
                        cv.addLayout(rem_row)

                    self.alerts_container.addWidget(card)

            # Interactive Checklist
            _clear_layout(self.checklist_container)
            self._checklist_boxes = []
            items = [(f"[PRE] {s}") for s in report.pre_update_checklist] + [
                (f"[POST] {s}") for s in report.post_update_checklist
            ]
            if not items:
                lbl = QLabel("No pre/post actions required.")
                lbl.setObjectName("MutedText")
                self.checklist_container.addWidget(lbl)
            else:
                for step in items:
                    cb = QCheckBox(step)
                    self.checklist_container.addWidget(cb)
                    self._checklist_boxes.append(cb)

            # Recommended Commands with individual Copy buttons
            _clear_layout(self.commands_container)
            if not report.recommended_commands:
                lbl = QLabel("No commands required.")
                lbl.setObjectName("MutedText")
                self.commands_container.addWidget(lbl)
            else:
                for cmd in report.recommended_commands:
                    row_frame = QFrame()
                    row_frame.setObjectName("SubPanel")
                    rh = QHBoxLayout(row_frame)
                    rh.setContentsMargins(10, 6, 8, 6)
                    cmd_lbl = QLabel(cmd)
                    cmd_lbl.setStyleSheet("font-family: monospace; font-size: 12px; color: #c9d1d9;")
                    cmd_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                    btn = QPushButton("Copy")
                    btn.setObjectName("SmallCopyBtn")
                    btn.clicked.connect(lambda _c=False, c=cmd: self._copy_text(c))
                    rh.addWidget(cmd_lbl, 1)
                    rh.addWidget(btn)
                    self.commands_container.addWidget(row_frame)

            # Category Breakdown Bars
            counts = report.counts_by_level
            self.severity_summary_lbl.setText(
                f"CRITICAL {counts.get('CRITICAL', 0)} · HIGH {counts.get('HIGH', 0)} · "
                f"MODERATE {counts.get('MODERATE', 0)} · LOW {counts.get('LOW', 0)}"
            )
            _clear_layout(self.category_bars_container)
            cats_sorted = list(report.counts_by_category.items())[:8]
            max_cat = max((v for _, v in cats_sorted), default=1)
            if not cats_sorted:
                lbl = QLabel("No packages in transaction.")
                lbl.setObjectName("MutedText")
                self.category_bars_container.addWidget(lbl)
            else:
                for cat_name, count in cats_sorted:
                    row = QHBoxLayout()
                    name_lbl = QLabel(cat_name)
                    name_lbl.setFixedWidth(135)
                    name_lbl.setStyleSheet("font-size: 12px; color: #c5ccd6;")
                    bar = QProgressBar()
                    bar.setRange(0, max_cat)
                    bar.setValue(count)
                    bar.setTextVisible(False)
                    cnt_lbl = QLabel(str(count))
                    cnt_lbl.setFixedWidth(36)
                    cnt_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
                    row.addWidget(name_lbl)
                    row.addWidget(bar, 1)
                    row.addWidget(cnt_lbl)
                    self.category_bars_container.addLayout(row)

            # Restart & Services
            self.reboot_val_lbl.setText("Yes — reboot after updating" if report.reboot_required else "No")
            self.session_val_lbl.setText("Yes — log out/in recommended" if report.session_restart_recommended else "No")
            self.services_val_lbl.setText(
                ", ".join(report.services_to_restart) if report.services_to_restart else "None"
            )
            self.aur_rebuilds_val_lbl.setText(
                ", ".join(report.aur_rebuild_candidates) if report.aur_rebuild_candidates else "None predicted"
            )

            # Packages View
            self._nav_buttons[1].setText(f"Packages ({report.total_packages})")
            self._current_impacts = list(report.package_impacts)
            cats = sorted({c for imp in self._current_impacts for c in imp.categories})
            chgs = sorted({imp.change_type for imp in self._current_impacts})

            self.pkg_cat_combo.blockSignals(True)
            self.pkg_cat_combo.clear()
            self.pkg_cat_combo.addItem("All categories", "ALL")
            for c in cats:
                self.pkg_cat_combo.addItem(c, c)
            self.pkg_cat_combo.blockSignals(False)

            self.pkg_chg_combo.blockSignals(True)
            self.pkg_chg_combo.clear()
            self.pkg_chg_combo.addItem("All changes", "ALL")
            for ch in chgs:
                self.pkg_chg_combo.addItem(ch, ch)
            self.pkg_chg_combo.blockSignals(False)
            self._filter_packages_table()

            # Hooks & Configs View
            self.hooks_table.setRowCount(len(report.hook_matches))
            for idx, h in enumerate(report.hook_matches):
                pkgs_str = ", ".join(h.matched_packages[:4])
                if len(h.matched_packages) > 4:
                    pkgs_str += f" (+{len(h.matched_packages) - 4})"
                self.hooks_table.setItem(idx, 0, QTableWidgetItem(h.when))
                self.hooks_table.setItem(idx, 1, QTableWidgetItem(h.name))
                self.hooks_table.setItem(idx, 2, QTableWidgetItem(h.description))
                self.hooks_table.setItem(idx, 3, QTableWidgetItem(pkgs_str))

            _clear_layout(self.pacnew_container)
            if p.pacnew_files:
                for path_str in p.pacnew_files:
                    lbl = QLabel(path_str)
                    lbl.setStyleSheet("font-family: monospace; font-size: 12px; color: #c68b2c;")
                    lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                    self.pacnew_container.addWidget(lbl)
            elif p.pacnew_count > 0:
                self.pacnew_container.addWidget(QLabel(f"{p.pacnew_count} .pacnew/.pacsave file(s) detected in /etc."))
            else:
                lbl = QLabel("No pending .pacnew or .pacsave files found in /etc.")
                lbl.setObjectName("MutedText")
                self.pacnew_container.addWidget(lbl)

            _clear_layout(self.news_container)
            if not report.news_alerts:
                msg = (
                    "No matching Arch Linux News advisories found."
                    if self.chk_news.isChecked()
                    else "Enable 'Arch News' in the top bar and re-check updates to match upstream announcements."
                )
                lbl = QLabel(msg)
                lbl.setWordWrap(True)
                lbl.setObjectName("MutedText")
                self.news_container.addWidget(lbl)
            else:
                for news in report.news_alerts:
                    tag = " [MANUAL INTERVENTION]" if news.manual_intervention else ""
                    item_lbl = QLabel(f"• {news.title}{tag}\n  {news.link}")
                    item_lbl.setWordWrap(True)
                    item_lbl.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                    self.news_container.addWidget(item_lbl)

        def _filter_packages_table(self) -> None:
            query = self.pkg_search_edit.text().strip().lower()
            lvl = self.pkg_level_combo.currentText()
            cat = str(self.pkg_cat_combo.currentData() or "ALL")
            chg = str(self.pkg_chg_combo.currentData() or "ALL")

            filtered: list[PackageImpact] = []
            for imp in self._current_impacts:
                if lvl != "ALL" and imp.risk_level.value != lvl:
                    continue
                if cat != "ALL" and cat not in imp.categories:
                    continue
                if chg != "ALL" and imp.change_type != chg:
                    continue
                if query:
                    hay = " ".join(
                        [
                            imp.update.name,
                            imp.update.old_version,
                            imp.update.new_version,
                            " ".join(imp.categories),
                            " ".join(imp.reasons),
                        ]
                    ).lower()
                    if query not in hay:
                        continue
                filtered.append(imp)

            self.pkg_shown_lbl.setText(f"Showing {len(filtered)} of {len(self._current_impacts)}")

            was_sorting = self.pkg_table.isSortingEnabled()
            self.pkg_table.setSortingEnabled(False)
            self.pkg_table.setRowCount(len(filtered))
            for idx, imp in enumerate(filtered):
                lvl_item = QTableWidgetItem(imp.risk_level.value)
                lvl_item.setForeground(QColor(_LEVEL_HEX.get(imp.risk_level.value, "#e4e8ee")))
                score_item = NumericTableItem(str(imp.risk_score), imp.risk_score)
                pkg_item = QTableWidgetItem(imp.update.name)
                trans_item = QTableWidgetItem(f"{imp.update.old_version} -> {imp.update.new_version}")
                chg_item = QTableWidgetItem(imp.change_type)
                repo_item = QTableWidgetItem(imp.update.repo or "-")
                cat_item = QTableWidgetItem(", ".join(imp.categories))

                self.pkg_table.setItem(idx, 0, lvl_item)
                self.pkg_table.setItem(idx, 1, score_item)
                self.pkg_table.setItem(idx, 2, pkg_item)
                self.pkg_table.setItem(idx, 3, trans_item)
                self.pkg_table.setItem(idx, 4, chg_item)
                self.pkg_table.setItem(idx, 5, repo_item)
                self.pkg_table.setItem(idx, 6, cat_item)
            self.pkg_table.setSortingEnabled(was_sorting)

        def _on_package_selected(self) -> None:
            selected = self.pkg_table.selectedItems()
            if not selected:
                return
            name_item = self.pkg_table.item(selected[0].row(), 2)
            if not name_item:
                return
            imp = next((i for i in self._current_impacts if i.update.name == name_item.text()), None)
            if imp is None:
                return

            self.det_name.setText(f"{imp.update.name} ({imp.risk_level.value} · {imp.risk_score}/100)")
            self.det_trans.setText(f"{imp.update.old_version} -> {imp.update.new_version} ({imp.change_type})")
            self.det_repo.setText(imp.update.repo or "unknown")
            self.det_cats.setText(", ".join(imp.categories))
            self.det_revdeps.setText(str(imp.reverse_dep_count))
            self.det_aur.setText(", ".join(imp.aur_dependents) if imp.aur_dependents else "None")

            restart_parts = []
            if imp.reboot_required:
                restart_parts.append("Reboot")
            if imp.session_restart:
                restart_parts.append("Session restart")
            if imp.services_to_restart:
                restart_parts.append("Services: " + ", ".join(imp.services_to_restart))
            self.det_restart.setText(", ".join(restart_parts) if restart_parts else "None")

            _clear_layout(self.det_reasons_layout)
            reasons = imp.reasons or ["Routine package update."]
            for reason in reasons:
                lbl = QLabel(f"• {reason}")
                lbl.setWordWrap(True)
                lbl.setStyleSheet("color: #c5ccd6; font-size: 12px;")
                self.det_reasons_layout.addWidget(lbl)

        def start_doctor_refresh(self) -> None:
            self.refresh_doctor_btn.setEnabled(False)
            worker = DoctorWorker()
            worker.finished_doctor.connect(self.apply_doctor)
            worker.failed.connect(lambda err: self._on_aux_error("System Health", err, self.refresh_doctor_btn))
            self._launch_worker(worker)

        def apply_doctor(self, payload: dict[str, Any]) -> None:
            self.refresh_doctor_btn.setEnabled(True)
            p = payload.get("posture", {})
            if p:
                snap_text = "Snapper active" if p.get("has_automatic_snapshots") else "No auto snapshots"
                self.sidebar_posture_lbl.setText(
                    f"{p.get('distro', 'Linux')} ({p.get('cachyos_tier', 'unknown')})\n"
                    f"Kernel: {p.get('running_kernel', 'unknown')}\n"
                    f"Boot: {p.get('bootloader', 'unknown')} / {p.get('initramfs', 'unknown')}\n"
                    f"{snap_text}"
                )
                self.health_posture_labels["distro"].setText(
                    f"{p.get('distro', 'Unknown')} ({p.get('cachyos_tier', 'unknown')})"
                )
                installed_k = ", ".join(p.get("installed_kernels", [])) or "none"
                self.health_posture_labels["kernels"].setText(
                    f"Running: {p.get('running_kernel', 'Unknown')}\nInstalled: {installed_k}"
                )
                self.health_posture_labels["boot"].setText(
                    f"{p.get('bootloader', 'unknown')} / {p.get('initramfs', 'unknown')}"
                )
                self.health_posture_labels["snapshots"].setText(
                    "Active (snap-pac / timeshift)" if p.get("has_automatic_snapshots") else "Not configured"
                )
                self.health_posture_labels["repos"].setText(
                    ", ".join(p.get("repo_priority", [])[:5]) or "unknown"
                )

            checks = payload.get("checks", [])
            self.doctor_table.setRowCount(len(checks))
            for idx, chk in enumerate(checks):
                st = str(chk.get("status", "INFO"))
                st_item = QTableWidgetItem(st)
                st_item.setForeground(QColor(_STATUS_HEX.get(st, "#e4e8ee")))
                self.doctor_table.setItem(idx, 0, st_item)
                self.doctor_table.setItem(idx, 1, QTableWidgetItem(str(chk.get("check", ""))))
                self.doctor_table.setItem(idx, 2, QTableWidgetItem(str(chk.get("detail", ""))))

        def start_aur_abi_scan(self) -> None:
            self.scan_aur_abi_btn.setEnabled(False)
            self.scan_aur_abi_btn.setText("Scanning...")
            worker = AurAbiWorker()
            worker.finished_abi.connect(self.apply_aur_abi)
            worker.failed.connect(
                lambda err: self._on_aux_error("AUR ABI", err, self.scan_aur_abi_btn, "Scan Installed AUR Packages")
            )
            self._launch_worker(worker)

        def apply_aur_abi(self, payload: dict[str, Any]) -> None:
            self.scan_aur_abi_btn.setEnabled(True)
            self.scan_aur_abi_btn.setText("Scan Installed AUR Packages")
            checked = payload.get("packages_checked", 0)
            py_ver = payload.get("current_python", "?")
            issues = payload.get("issues", [])

            if not issues:
                self.aur_abi_summary_lbl.setText(
                    f"Healthy: {checked} foreign package(s) checked against Python {py_ver} — 0 ABI issues."
                )
            else:
                self.aur_abi_summary_lbl.setText(
                    f"Rebuild advised: {len(issues)} of {checked} foreign package(s) have broken links or stale Python paths."
                )

            self.aur_abi_table.setRowCount(len(issues))
            for idx, item in enumerate(issues):
                self.aur_abi_table.setItem(idx, 0, QTableWidgetItem(str(item.get("package", ""))))
                self.aur_abi_table.setItem(
                    idx, 1, QTableWidgetItem(", ".join(item.get("missing_shared_libs", [])) or "none")
                )
                self.aur_abi_table.setItem(
                    idx, 2, QTableWidgetItem(", ".join(item.get("stale_python_versions", [])) or "none")
                )

        def _on_aux_error(
            self,
            label: str,
            err: str,
            btn: QPushButton,
            restore_text: str | None = None,
        ) -> None:
            btn.setEnabled(True)
            if restore_text:
                btn.setText(restore_text)
            self.statusBar().showMessage(f"{label} error: {err}")

        def refresh_history(self) -> None:
            rows = list_report_history(history_dir=self._history_dir)
            self.history_table.setRowCount(len(rows))
            for idx, item in enumerate(rows):
                ts_item = QTableWidgetItem(str(item.get("generated_at", "")))
                ts_item.setData(Qt.ItemDataRole.UserRole, str(item.get("file", "")))
                lvl = str(item.get("overall_risk_level", "LOW"))
                lvl_item = QTableWidgetItem(lvl)
                lvl_item.setForeground(QColor(_LEVEL_HEX.get(lvl, "#e4e8ee")))
                self.history_table.setItem(idx, 0, ts_item)
                self.history_table.setItem(idx, 1, lvl_item)
                self.history_table.setItem(idx, 2, QTableWidgetItem(str(item.get("overall_risk_score", 0))))
                self.history_table.setItem(idx, 3, QTableWidgetItem(str(item.get("total_packages", 0))))
                self.history_table.setItem(idx, 4, QTableWidgetItem(str(item.get("data_source", ""))))

        def _open_selected_history(self) -> None:
            selected = self.history_table.selectedItems()
            if not selected:
                return
            ts_item = self.history_table.item(selected[0].row(), 0)
            if not ts_item:
                return
            file_path = Path(str(ts_item.data(Qt.ItemDataRole.UserRole) or ""))
            if not file_path.is_file():
                return
            try:
                data = json.loads(file_path.read_text(encoding="utf-8"))
                report = ImpactReport.from_dict(data)
                self.apply_report(report)
                self.switch_view(0)
                self.statusBar().showMessage(f"Loaded historical audit from {file_path.name}")
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                QMessageBox.warning(self, "History Load Error", str(exc))

        def _open_update_file(self) -> None:
            path, _ = QFileDialog.getOpenFileName(
                self,
                "Open Package Update List",
                "",
                "Text or JSON Files (*.txt *.json);;All Files (*)",
            )
            if path:
                self.start_scan(input_file=path)

        def _export_report(self, fmt: str) -> None:
            with self._lock:
                report = self._latest_report
            if report is None:
                QMessageBox.information(self, "Export Report", "Run an update check first before exporting.")
                return
            ext = "md" if fmt == "md" else fmt
            out_path, _ = QFileDialog.getSaveFileName(
                self,
                "Export Impact Report",
                f"cachyos-impact-report.{ext}",
                f"{fmt.upper()} (*.{ext})",
            )
            if not out_path:
                return
            if fmt == "json":
                content = format_json(report)
            elif fmt == "md":
                content = format_markdown(report)
            else:
                content = format_html(report)
            Path(out_path).write_text(content + "\n", encoding="utf-8")
            self.statusBar().showMessage(f"Exported report to {out_path}")

        def _copy_text(self, text: str) -> None:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(text)
            self.statusBar().showMessage(f"Copied to clipboard: {text}")

        def _show_about(self) -> None:
            QMessageBox.about(
                self,
                "About CachyOS Update Impact Analyzer",
                f"<b>CachyOS Update Impact Analyzer</b> v{__version__}<br><br>"
                "Read-only pre-flight analyzer for CachyOS &amp; Arch Linux updates: "
                "kernel/NVIDIA coherence, ALPM hooks, AUR ABI integrity, and snapshot readiness.",
            )

        def closeEvent(self, event: Any) -> None:  # noqa: N802
            for worker in list(self._workers):
                if worker.isRunning():
                    worker.wait(3000)
            super().closeEvent(event)


def launch_gui(history_dir: str | None = None, offline: bool = False) -> int:
    """Launch the native Qt6 desktop application."""
    if not HAS_PYSIDE6:
        print(
            "Error: PySide6 is not installed. On CachyOS/Arch, install it with: sudo pacman -S pyside6",
            file=sys.stderr,
        )
        return 1

    app = QApplication.instance()
    created_app = app is None
    if app is None:
        app = QApplication(sys.argv)
    app.setApplicationName("CachyOS Update Impact Analyzer")

    window = MainWindow(history_dir=history_dir, offline_default=offline, auto_scan=True)
    window.show()
    if created_app:
        return int(app.exec())
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cachy-impact-gui",
        description="Launch the native Qt6 desktop application for CachyOS Update Impact Analyzer.",
    )
    parser.add_argument("--history-dir", metavar="PATH", help="Override history storage directory.")
    parser.add_argument("--offline", action="store_true", help="Default to local sync DB (`pacman -Qu`).")
    args = parser.parse_args(list(argv) if argv is not None else None)
    return launch_gui(history_dir=args.history_dir, offline=args.offline)
