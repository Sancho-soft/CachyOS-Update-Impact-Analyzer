"""Command-line interface for CachyOS Update Impact Analyzer."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from .analyzer import analyze_updates
from .aur_abi import scan_foreign_packages
from .formatters import format_html, format_json, format_markdown, format_terminal
from .history import list_report_history, save_report_history
from .hooks import scan_alpm_hooks
from .models import PackageUpdate, RiskLevel
from .news import collect_news_alerts
from .pacman import (
    enrich_with_sync_metadata,
    fetch_pending_updates,
    get_repo_priority,
    load_installed_packages,
    parse_update_lines,
)
from .rules import ABI_SENSITIVE_PACKAGES
from .system_info import build_doctor_report, collect_system_posture

_SUBCOMMANDS = frozenset({"analyze", "check-package", "doctor", "history", "aur-check", "gui"})


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cachy-impact",
        description="Pre-flight risk, ABI, and kernel/module coherence analyzer for CachyOS updates.",
    )
    sub = parser.add_subparsers(dest="command")

    # analyze
    p_analyze = sub.add_parser("analyze", help="Analyze pending system or file updates.")
    p_analyze.add_argument("--offline", action="store_true", help="Use local `pacman -Qu` instead of `checkupdates`.")
    p_analyze.add_argument("--aur", action="store_true", help="Include foreign/AUR updates via `paru -Qua` or `yay -Qua`.")
    p_analyze.add_argument("--input", metavar="PATH", help="Read update lines (`pkg old -> new` or JSON) from a file.")
    p_analyze.add_argument("--stdin", action="store_true", help="Read update lines from standard input.")
    p_analyze.add_argument(
        "--format",
        choices=("terminal", "markdown", "json", "html"),
        default="terminal",
        help="Output format (default: terminal).",
    )
    p_analyze.add_argument("--output", metavar="PATH", help="Write formatted output to a file instead of stdout.")
    p_analyze.add_argument("--no-color", action="store_true", help="Disable ANSI color codes in terminal output.")
    p_analyze.add_argument("--verbose", action="store_true", help="Show all packages and detailed reasons.")
    p_analyze.add_argument("--fetch-news", action="store_true", help="Fetch Arch Linux News RSS feed and match packages.")
    p_analyze.add_argument("--news-file", metavar="PATH", help="Load Arch/CachyOS news from a local RSS or JSON file.")
    p_analyze.add_argument(
        "--fail-on",
        choices=("low", "moderate", "high", "critical"),
        help="Exit with code 2 if overall risk meets or exceeds this threshold.",
    )
    p_analyze.add_argument("--save-history", action="store_true", help="Save JSON report to local history directory.")
    p_analyze.add_argument("--history-dir", metavar="PATH", help="Override history storage directory.")
    p_analyze.add_argument("--no-local-db", action="store_true", help="Skip querying local pacman DB (useful for synthetic inputs).")

    # check-package
    p_pkg = sub.add_parser("check-package", help="Inspect risk profile and dependents of a single package.")
    p_pkg.add_argument("name", help="Package name to inspect.")
    p_pkg.add_argument("old_version", nargs="?", help="Optional old version.")
    p_pkg.add_argument("new_version", nargs="?", help="Optional new version.")
    p_pkg.add_argument("--format", choices=("terminal", "json"), default="terminal")

    # doctor
    p_doc = sub.add_parser("doctor", help="Audit CachyOS update readiness (repos, kernels, snapshots, .pacnew).")
    p_doc.add_argument("--format", choices=("terminal", "json"), default="terminal")

    # history
    p_hist = sub.add_parser("history", help="List previously saved impact analyses.")
    p_hist.add_argument("--limit", type=int, default=15, help="Maximum history entries to display.")
    p_hist.add_argument("--history-dir", metavar="PATH", help="Override history directory.")
    p_hist.add_argument("--format", choices=("terminal", "json"), default="terminal")

    # aur-check
    p_aur = sub.add_parser("aur-check", help="Scan foreign/AUR packages for broken shared libraries or stale Python paths.")
    p_aur.add_argument("--json", action="store_true", help="Emit JSON output.")
    p_aur.add_argument("--limit", type=int, default=0, help="Limit number of foreign packages inspected.")

    # gui
    p_gui = sub.add_parser("gui", help="Launch the native Qt6/PySide6 desktop application.")
    p_gui.add_argument("--history-dir", metavar="PATH", help="Override history storage directory.")
    p_gui.add_argument("--offline", action="store_true", help="Default to local sync DB (`pacman -Qu`).")

    return parser


def _normalize_argv(argv: Sequence[str]) -> list[str]:
    args = list(argv)
    if not args:
        return ["analyze"]
    first = args[0]
    if first in ("-h", "--help") or first in _SUBCOMMANDS:
        return args
    return ["analyze", *args]


def _run_analyze(args: argparse.Namespace) -> int:
    warnings: list[str] = []
    repo_priority = [] if args.no_local_db else get_repo_priority()
    installed = {} if args.no_local_db else load_installed_packages()
    posture = collect_system_posture(installed, repo_priority)

    if args.input:
        input_path = Path(args.input)
        if not input_path.is_file():
            print(f"Error: input file not found: {args.input}", file=sys.stderr)
            return 1
        raw_text = input_path.read_text(encoding="utf-8", errors="replace")
        updates = parse_update_lines(raw_text)
        data_source = f"file:{args.input}"
    elif args.stdin:
        updates = parse_update_lines(sys.stdin.read())
        data_source = "stdin"
    else:
        updates, data_source, fetch_warnings = fetch_pending_updates(
            offline=args.offline,
            include_aur=args.aur,
        )
        warnings.extend(fetch_warnings)
        if not args.no_local_db:
            enrich_with_sync_metadata(updates, repo_priority)

    updated_names = [u.name for u in updates]
    hook_matches = [] if args.no_local_db else scan_alpm_hooks(updated_names)
    news_alerts, news_warnings = collect_news_alerts(
        updated_packages=updated_names,
        fetch_news=args.fetch_news,
        news_file=args.news_file,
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

    if args.save_history:
        saved_path = save_report_history(report, history_dir=args.history_dir)
        report.warnings.append(f"Saved history report to {saved_path}")

    if args.format == "json":
        rendered = format_json(report)
    elif args.format == "markdown":
        rendered = format_markdown(report)
    elif args.format == "html":
        rendered = format_html(report)
    else:
        use_color = sys.stdout.isatty() and not args.no_color and not args.output
        rendered = format_terminal(report, use_color=use_color, verbose=args.verbose)

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)

    if args.fail_on:
        threshold = RiskLevel.from_string(args.fail_on)
        if report.overall_risk_level >= threshold:
            return 2
    return 0


def _run_check_package(args: argparse.Namespace) -> int:
    repo_priority = get_repo_priority()
    installed = load_installed_packages()
    posture = collect_system_posture(installed, repo_priority)

    inst = installed.get(args.name)
    old_v = args.old_version or (inst.version if inst else "1.0.0-1")
    new_v = args.new_version or (inst.version if inst else "2.0.0-1")

    report = analyze_updates(
        updates=[PackageUpdate(name=args.name, old_version=old_v, new_version=new_v)],
        installed=installed,
        posture=posture,
        hook_matches=scan_alpm_hooks([args.name]),
        data_source="check-package",
    )

    if args.format == "json":
        print(format_json(report))
    else:
        impact = report.package_impacts[0]
        print(f"Package          : {args.name} ({'installed' if inst else 'not installed'})")
        print(f"Version Evaluated: {old_v} -> {new_v} ({impact.change_type})")
        print(f"Risk             : {impact.risk_level.value} ({impact.risk_score}/100)")
        print(f"Categories       : {', '.join(impact.categories)}")
        print(f"ABI Sensitive    : {'Yes' if args.name in ABI_SENSITIVE_PACKAGES else 'No'}")
        print(f"Reverse Deps     : {impact.reverse_dep_count}")
        print(f"AUR Dependents   : {', '.join(impact.aur_dependents) if impact.aur_dependents else 'None'}")
        print(f"Reboot Required  : {'Yes' if impact.reboot_required else 'No'}")
        if impact.reasons:
            print("Reasons:")
            for r in impact.reasons:
                print(f"  - {r}")
    return 0


def _run_doctor(args: argparse.Namespace) -> int:
    repo_priority = get_repo_priority()
    installed = load_installed_packages()
    posture = collect_system_posture(installed, repo_priority)
    payload = build_doctor_report(installed, posture)
    checks = payload["checks"]

    if args.format == "json":
        print(json.dumps(payload, indent=2))
    else:
        print("CachyOS Update Readiness Doctor")
        print("=" * 48)
        print(f"Distro    : {posture.distro}")
        print(f"Tier      : {posture.cachyos_tier}")
        print(f"Boot/FS   : {posture.bootloader} / {posture.initramfs} / {posture.root_fs}")
        print("")
        for item in checks:
            print(f"[{item['status']:<4}] {item['check']}: {item['detail']}")
    return 0


def _run_aur_check(args: argparse.Namespace) -> int:
    result = scan_foreign_packages(limit=args.limit)
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(
            f"Checked {result['packages_checked']} foreign package(s) "
            f"(system Python {result.get('current_python')})"
        )
        if result.get("warning"):
            print(f"Warning: {result['warning']}")
        issues = result.get("issues", [])
        if not issues:
            print("No missing shared libraries or stale Python site-packages detected.")
        else:
            for item in issues:
                print(
                    f"- {item['package']}: missing_libs={item['missing_shared_libs']} "
                    f"stale_py={item['stale_python_versions']}"
                )
    return 0


def _run_history(args: argparse.Namespace) -> int:
    items = list_report_history(history_dir=args.history_dir, limit=args.limit)
    if args.format == "json":
        print(json.dumps(items, indent=2))
        return 0

    if not items:
        print("No saved analysis history found.")
        return 0

    print(f"{'TIMESTAMP':<26} {'RISK':<10} {'SCORE':>5} {'PKGS':>5}  {'SOURCE'}")
    print("-" * 74)
    for item in items:
        print(
            f"{item['generated_at']:<26} {item['overall_risk_level']:<10} "
            f"{item['overall_risk_score']:>5} {item['total_packages']:>5}  {item['data_source']}"
        )
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    normalized = _normalize_argv(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(normalized)

    if args.command == "analyze":
        return _run_analyze(args)
    if args.command == "check-package":
        return _run_check_package(args)
    if args.command == "doctor":
        return _run_doctor(args)
    if args.command == "history":
        return _run_history(args)
    if args.command == "aur-check":
        return _run_aur_check(args)
    if args.command == "gui":
        from .gui import launch_gui

        return launch_gui(history_dir=args.history_dir, offline=args.offline)
    parser.print_help()
    return 1
