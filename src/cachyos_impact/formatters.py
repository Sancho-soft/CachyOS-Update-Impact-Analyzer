"""Output formatters for terminal, Markdown, JSON, and standalone HTML reports."""

from __future__ import annotations

import html
import json

from .models import ImpactReport, RiskLevel

_ANSI_RESET = "\033[0m"
_ANSI_BOLD = "\033[1m"
_ANSI_DIM = "\033[2m"
_ANSI_COLORS: dict[RiskLevel, str] = {
    RiskLevel.LOW: "\033[32m",       # Green
    RiskLevel.MODERATE: "\033[33m",  # Yellow
    RiskLevel.HIGH: "\033[38;5;208m",  # Orange
    RiskLevel.CRITICAL: "\033[31m",  # Red
}


def _c(text: str, code: str, use_color: bool) -> str:
    return f"{code}{text}{_ANSI_RESET}" if use_color else text


def _risk_meter(score: int, width: int = 24) -> str:
    filled = round((max(0, min(100, score)) / 100) * width)
    return "[" + ("#" * filled) + ("-" * (width - filled)) + "]"


def format_json(report: ImpactReport) -> str:
    """Serialize ImpactReport as formatted JSON."""
    return json.dumps(report.to_dict(), indent=2)


def format_terminal(report: ImpactReport, use_color: bool = True, verbose: bool = False) -> str:
    """Render a concise, readable terminal report with optional ANSI colors."""
    lines: list[str] = []
    lvl = report.overall_risk_level
    lvl_color = _ANSI_COLORS[lvl]

    lines.append(_c("CachyOS Update Impact Analyzer", _ANSI_BOLD, use_color))
    lines.append("=" * 64)
    badge = _c(f" {lvl.value} ({report.overall_risk_score}/100) ", _ANSI_BOLD + lvl_color, use_color)
    lines.append(f"Overall Risk : {badge}  {_risk_meter(report.overall_risk_score)}")
    lines.append(f"Data Source  : {report.data_source}  ({report.total_packages} pending updates)")

    p = report.system_posture
    snap_state = "active (snap-pac)" if p.has_snap_pac else ("timeshift" if p.has_timeshift else "not detected")
    lines.append(
        f"Host Posture : {p.distro} | tier={p.cachyos_tier} | kernel={p.running_kernel} | "
        f"boot={p.bootloader}/{p.initramfs} | fs={p.root_fs} | snapshots={snap_state}"
    )

    counts = report.counts_by_level
    lines.append(
        f"Risk Counts  : CRITICAL={counts['CRITICAL']}  HIGH={counts['HIGH']}  "
        f"MODERATE={counts['MODERATE']}  LOW={counts['LOW']}"
    )
    lines.append(
        f"Restart Need : reboot={'YES' if report.reboot_required else 'no'} | "
        f"session={'YES' if report.session_restart_recommended else 'no'} | "
        f"services={', '.join(report.services_to_restart) if report.services_to_restart else 'none'}"
    )

    if report.warnings:
        lines.append("")
        lines.append(_c("Warnings", _ANSI_BOLD, use_color))
        for w in report.warnings:
            lines.append(f"  ! {w}")

    if report.coherence_alerts:
        lines.append("")
        lines.append(_c("Coherence & Safety Alerts", _ANSI_BOLD, use_color))
        for alert in report.coherence_alerts:
            sev = _c(f"[{alert.severity.value}]", _ANSI_BOLD + _ANSI_COLORS[alert.severity], use_color)
            lines.append(f"  {sev} {alert.title} ({alert.code})")
            lines.append(f"      {alert.details}")
            if alert.remediation:
                lines.append(f"      -> Action: {alert.remediation}")

    if report.news_alerts:
        lines.append("")
        lines.append(_c("Matched Upstream News", _ANSI_BOLD, use_color))
        for news in report.news_alerts:
            flag = " [MANUAL INTERVENTION]" if news.manual_intervention else ""
            lines.append(f"  * {news.title}{flag}")
            if news.matched_packages:
                lines.append(f"    Packages: {', '.join(news.matched_packages)}")
            if news.link:
                lines.append(f"    URL: {news.link}")

    if report.package_impacts:
        lines.append("")
        shown = report.package_impacts if verbose else [
            imp for imp in report.package_impacts if imp.risk_level >= RiskLevel.MODERATE
        ][:20]
        if not shown:
            shown = report.package_impacts[:10]
        title = "All Package Impacts" if verbose else f"Top Impacted Packages (showing {len(shown)} of {report.total_packages})"
        lines.append(_c(title, _ANSI_BOLD, use_color))
        lines.append(f"  {'LEVEL':<9} {'SCORE':>5}  {'PACKAGE':<30} {'TRANSITION':<28} {'CATEGORIES'}")
        lines.append("  " + "-" * 96)
        for imp in shown:
            lvl_str = _c(f"{imp.risk_level.value:<9}", _ANSI_COLORS[imp.risk_level], use_color)
            trans = f"{imp.update.old_version} -> {imp.update.new_version}"
            if len(trans) > 27:
                trans = trans[:24] + "..."
            cats = ",".join(imp.categories[:2])
            lines.append(f"  {lvl_str} {imp.risk_score:>5}  {imp.update.name:<30} {trans:<28} {cats}")
            if verbose and imp.reasons:
                for r in imp.reasons:
                    lines.append(f"      - {r}")

    if report.hook_matches:
        lines.append("")
        lines.append(_c(f"ALPM Hooks Expected to Fire ({len(report.hook_matches)})", _ANSI_BOLD, use_color))
        for hook in report.hook_matches[:12]:
            pkgs = ", ".join(hook.matched_packages[:4])
            if len(hook.matched_packages) > 4:
                pkgs += f" (+{len(hook.matched_packages) - 4})"
            lines.append(f"  - [{hook.when}] {hook.name}: {hook.description} ({pkgs})")

    if report.aur_rebuild_candidates:
        lines.append("")
        lines.append(_c("AUR / Foreign Rebuild Watchlist", _ANSI_BOLD, use_color))
        lines.append("  " + ", ".join(report.aur_rebuild_candidates))

    if report.pre_update_checklist or report.post_update_checklist:
        lines.append("")
        lines.append(_c("Actionable Checklist", _ANSI_BOLD, use_color))
        for step in report.pre_update_checklist:
            lines.append(f"  [PRE ] {step}")
        for step in report.post_update_checklist:
            lines.append(f"  [POST] {step}")

    if report.recommended_commands:
        lines.append("")
        lines.append(_c("Recommended Commands", _ANSI_BOLD, use_color))
        for cmd in report.recommended_commands:
            lines.append(f"  $ {cmd}")

    return "\n".join(lines)


def format_markdown(report: ImpactReport) -> str:
    """Render ImpactReport as GitHub-flavored Markdown."""
    p = report.system_posture
    lines: list[str] = [
        "# CachyOS Update Impact Report",
        "",
        f"- **Generated:** `{report.generated_at}`",
        f"- **Data Source:** `{report.data_source}`",
        f"- **Overall Risk:** **{report.overall_risk_level.value}** (`{report.overall_risk_score}/100`)",
        f"- **Total Pending Updates:** `{report.total_packages}`",
        f"- **Host Posture:** `{p.distro}` | Tier: `{p.cachyos_tier}` | Running Kernel: `{p.running_kernel}` | Boot/Initramfs: `{p.bootloader}/{p.initramfs}` | Root FS: `{p.root_fs}`",
        f"- **Reboot Required:** `{'Yes' if report.reboot_required else 'No'}` | **Session Restart:** `{'Yes' if report.session_restart_recommended else 'No'}`",
        "",
    ]

    if report.coherence_alerts:
        lines.extend(["## Coherence & Safety Alerts", ""])
        for alert in report.coherence_alerts:
            lines.append(f"- **[{alert.severity.value}] {alert.title}** (`{alert.code}`): {alert.details}")
            if alert.remediation:
                lines.append(f"  - *Remediation:* {alert.remediation}")
        lines.append("")

    if report.package_impacts:
        lines.extend(
            [
                "## Impacted Packages",
                "",
                "| Risk | Score | Package | Transition | Change | Categories |",
                "| :--- | ---: | :--- | :--- | :--- | :--- |",
            ]
        )
        for imp in report.package_impacts[:50]:
            lines.append(
                f"| {imp.risk_level.value} | {imp.risk_score} | `{imp.update.name}` | "
                f"`{imp.update.old_version}` -> `{imp.update.new_version}` | {imp.change_type} | "
                f"{', '.join(imp.categories)} |"
            )
        lines.append("")

    if report.aur_rebuild_candidates:
        lines.extend(
            [
                "## AUR Rebuild Candidates",
                "",
                ", ".join(f"`{pkg}`" for pkg in report.aur_rebuild_candidates),
                "",
            ]
        )

    if report.pre_update_checklist or report.post_update_checklist:
        lines.extend(["## Checklists", ""])
        for item in report.pre_update_checklist:
            lines.append(f"- [ ] **[PRE]** {item}")
        for item in report.post_update_checklist:
            lines.append(f"- [ ] **[POST]** {item}")
        lines.append("")

    if report.recommended_commands:
        lines.extend(["## Recommended Commands", "", "```bash"])
        lines.extend(report.recommended_commands)
        lines.extend(["```", ""])

    return "\n".join(lines)


def format_html(report: ImpactReport) -> str:
    """Render a self-contained dark-mode HTML report with interactive filtering."""
    e = html.escape
    p = report.system_posture
    lvl = report.overall_risk_level.value

    alert_cards = []
    for a in report.coherence_alerts:
        alert_cards.append(
            f'<div class="alert sev-{e(a.severity.value)}">'
            f'<div class="alert-head"><span class="badge sev-{e(a.severity.value)}">{e(a.severity.value)}</span> '
            f'<strong>{e(a.title)}</strong> <code>{e(a.code)}</code></div>'
            f'<p>{e(a.details)}</p>'
            f'<p class="rem"><strong>Action:</strong> {e(a.remediation)}</p>'
            f"</div>"
        )
    alerts_html = "\n".join(alert_cards) if alert_cards else '<p class="muted">No coherence hazards detected.</p>'

    pkg_rows = []
    for imp in report.package_impacts:
        cats = ", ".join(imp.categories)
        reasons = "; ".join(imp.reasons)
        pkg_rows.append(
            f'<tr data-level="{e(imp.risk_level.value)}" data-cat="{e(cats)}">'
            f'<td><span class="badge sev-{e(imp.risk_level.value)}">{e(imp.risk_level.value)}</span></td>'
            f"<td>{imp.risk_score}</td>"
            f"<td><strong>{e(imp.update.name)}</strong></td>"
            f"<td><code>{e(imp.update.old_version)}</code> &rarr; <code>{e(imp.update.new_version)}</code></td>"
            f"<td>{e(imp.change_type)}</td>"
            f"<td>{e(cats)}</td>"
            f"<td class=\"muted\">{e(reasons)}</td>"
            f"</tr>"
        )

    checklist_items = "".join(
        f"<li><strong>[PRE]</strong> {e(item)}</li>" for item in report.pre_update_checklist
    ) + "".join(
        f"<li><strong>[POST]</strong> {e(item)}</li>" for item in report.post_update_checklist
    )

    cmds_html = e("\n".join(report.recommended_commands)) if report.recommended_commands else "# No actions required"

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CachyOS Update Impact Report — {e(lvl)}</title>
<style>
  :root {{
    --bg: #0d1117; --card: #161b22; --border: #30363d; --text: #e6edf3; --muted: #8b949e;
    --low: #2ea043; --mod: #d29922; --high: #f0883e; --crit: #f85149; --accent: #58a6ff;
  }}
  body {{ font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); margin: 0; padding: 24px; line-height: 1.5; }}
  .container {{ max-width: 1180px; margin: 0 auto; }}
  .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 18px 22px; margin-bottom: 18px; }}
  h1, h2 {{ margin-top: 0; }}
  .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 12px; }}
  .stat {{ background: #0d1117; border: 1px solid var(--border); border-radius: 8px; padding: 12px; }}
  .stat-label {{ font-size: 12px; color: var(--muted); text-transform: uppercase; }}
  .stat-val {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
  .badge {{ display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 12px; font-weight: 700; }}
  .sev-LOW {{ background: rgba(46,160,67,0.2); color: #3fb950; border: 1px solid var(--low); }}
  .sev-MODERATE {{ background: rgba(210,153,34,0.2); color: #e3b341; border: 1px solid var(--mod); }}
  .sev-HIGH {{ background: rgba(240,136,62,0.2); color: #ffa657; border: 1px solid var(--high); }}
  .sev-CRITICAL {{ background: rgba(248,81,73,0.2); color: #ff7b72; border: 1px solid var(--crit); }}
  .alert {{ border-left: 4px solid var(--border); padding: 10px 14px; margin-bottom: 10px; background: #0d1117; border-radius: 6px; }}
  .alert.sev-CRITICAL {{ border-left-color: var(--crit); }}
  .alert.sev-HIGH {{ border-left-color: var(--high); }}
  .alert.sev-MODERATE {{ border-left-color: var(--mod); }}
  .alert.sev-LOW {{ border-left-color: var(--low); }}
  .controls {{ display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 12px; }}
  input, select {{ background: #0d1117; color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 7px 10px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
  th, td {{ text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }}
  th {{ color: var(--muted); font-weight: 600; }}
  .muted {{ color: var(--muted); }}
  pre {{ background: #0d1117; border: 1px solid var(--border); border-radius: 8px; padding: 12px; overflow-x: auto; }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }}
</style>
</head>
<body>
<div class="container">
  <div class="card">
    <h1>CachyOS Update Impact Report <span class="badge sev-{e(lvl)}">{e(lvl)} ({report.overall_risk_score}/100)</span></h1>
    <p class="muted">Generated {e(report.generated_at)} &bull; Source: <code>{e(report.data_source)}</code> &bull; Host: {e(p.distro)} ({e(p.cachyos_tier)}, kernel {e(p.running_kernel)})</p>
    <div class="grid">
      <div class="stat"><div class="stat-label">Pending Updates</div><div class="stat-val">{report.total_packages}</div></div>
      <div class="stat"><div class="stat-label">Critical / High</div><div class="stat-val">{report.counts_by_level['CRITICAL']} / {report.counts_by_level['HIGH']}</div></div>
      <div class="stat"><div class="stat-label">Reboot Required</div><div class="stat-val">{'YES' if report.reboot_required else 'No'}</div></div>
      <div class="stat"><div class="stat-label">Snapshots</div><div class="stat-val">{'Active' if p.has_automatic_snapshots else 'Missing'}</div></div>
    </div>
  </div>

  <div class="card">
    <h2>Coherence &amp; Safety Alerts</h2>
    {alerts_html}
  </div>

  <div class="card">
    <h2>Actionable Checklist &amp; Commands</h2>
    <ul>{checklist_items}</ul>
    <pre><code>{cmds_html}</code></pre>
  </div>

  <div class="card">
    <h2>Package Breakdown ({report.total_packages})</h2>
    <div class="controls">
      <input id="searchBox" type="search" placeholder="Filter package or reason...">
      <select id="levelFilter">
        <option value="ALL">All severities</option>
        <option value="CRITICAL">CRITICAL</option>
        <option value="HIGH">HIGH</option>
        <option value="MODERATE">MODERATE</option>
        <option value="LOW">LOW</option>
      </select>
    </div>
    <table>
      <thead><tr><th>Risk</th><th>Score</th><th>Package</th><th>Transition</th><th>Change</th><th>Categories</th><th>Reasons</th></tr></thead>
      <tbody id="pkgBody">{"".join(pkg_rows)}</tbody>
    </table>
  </div>
</div>
<script>
const searchBox = document.getElementById('searchBox');
const levelFilter = document.getElementById('levelFilter');
const rows = Array.from(document.querySelectorAll('#pkgBody tr'));
function applyFilters() {{
  const q = searchBox.value.toLowerCase();
  const lvl = levelFilter.value;
  for (const row of rows) {{
    const matchLevel = lvl === 'ALL' || row.dataset.level === lvl;
    const matchText = !q || row.textContent.toLowerCase().includes(q);
    row.style.display = (matchLevel && matchText) ? '' : 'none';
  }}
}}
searchBox.addEventListener('input', applyFilters);
levelFilter.addEventListener('change', applyFilters);
</script>
</body>
</html>
"""
