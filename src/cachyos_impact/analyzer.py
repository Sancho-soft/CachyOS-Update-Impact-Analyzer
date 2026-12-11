"""Core update impact and cross-package coherence analysis engine."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from .models import (
    CoherenceAlert,
    HookMatch,
    ImpactReport,
    InstalledPackage,
    NewsAlert,
    PackageImpact,
    PackageUpdate,
    RiskLevel,
    SystemPosture,
)
from .rules import (
    ABI_SENSITIVE_PACKAGES,
    CHANGE_TYPE_WEIGHTS,
    SERVICE_RESTART_MAP,
    is_kernel_package,
    kernel_companion_packages,
    match_package_categories,
    requires_reboot,
)
from .versioning import classify_version_change, upstream_base


def _score_to_package_level(score: int) -> RiskLevel:
    if score >= 65:
        return RiskLevel.CRITICAL
    if score >= 45:
        return RiskLevel.HIGH
    if score >= 22:
        return RiskLevel.MODERATE
    return RiskLevel.LOW


def _score_to_overall_level(score: int) -> RiskLevel:
    if score >= 75:
        return RiskLevel.CRITICAL
    if score >= 50:
        return RiskLevel.HIGH
    if score >= 25:
        return RiskLevel.MODERATE
    return RiskLevel.LOW


def _find_aur_dependents(
    pkg_name: str,
    installed: dict[str, InstalledPackage],
) -> list[str]:
    """Find installed foreign/AUR packages that directly depend on pkg_name."""
    dependents: set[str] = set()
    pkg_info = installed.get(pkg_name)
    if pkg_info:
        for req in pkg_info.required_by:
            req_pkg = installed.get(req)
            if req_pkg and req_pkg.is_foreign:
                dependents.add(req)

    for candidate in installed.values():
        if candidate.is_foreign and pkg_name in candidate.depends_on:
            dependents.add(candidate.name)

    return sorted(dependents)


def _kernel_matches_running(kernel_pkg: str, running_kernel: str) -> bool:
    """Heuristically check if an updating kernel package matches `uname -r`."""
    rk = running_kernel.lower()
    if not rk or rk == "unknown":
        return False
    if kernel_pkg == "linux-cachyos":
        # e.g. `7.3.6-1-cachyos` (as opposed to `-cachyos-lts`, `-cachyos-bore`, etc.)
        return rk.endswith("-cachyos")
    if kernel_pkg.startswith("linux-cachyos-"):
        flavor = kernel_pkg.removeprefix("linux-cachyos-")
        return f"cachyos-{flavor}" in rk
    if kernel_pkg == "linux":
        return "-arch" in rk and "-lts" not in rk and "-zen" not in rk
    if kernel_pkg.startswith("linux-"):
        flavor = kernel_pkg.removeprefix("linux-")
        return f"-{flavor}" in rk
    return False


def _kernel_major_minor(version: str) -> str:
    """Normalize kernel upstream version to major.minor (e.g. `7.3.8` -> `7.3`)."""
    base = upstream_base(version)
    parts = base.split(".")
    if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
        return f"{parts[0]}.{parts[1]}"
    return base


def _analyze_single_package(
    update: PackageUpdate,
    installed: dict[str, InstalledPackage],
) -> PackageImpact:
    change_type = classify_version_change(update.old_version, update.new_version)
    matched_rules = match_package_categories(update.name)
    categories = [rule.name for rule in matched_rules] or ["userspace"]
    reasons: list[str] = []

    base_score = max((rule.base_weight for rule in matched_rules), default=6)
    change_weight = CHANGE_TYPE_WEIGHTS.get(change_type, 0)

    inst_info = installed.get(update.name)
    rev_dep_count = len(inst_info.required_by) if inst_info else 0
    blast_bonus = min(14, rev_dep_count // 4) if rev_dep_count >= 4 else 0

    aur_dependents = _find_aur_dependents(update.name, installed)
    aur_bonus = 0
    if aur_dependents and update.name in ABI_SENSITIVE_PACKAGES:
        minor_sensitive = ABI_SENSITIVE_PACKAGES[update.name]
        if change_type in ("major", "epoch_bump") or (minor_sensitive and change_type == "minor"):
            aur_bonus = 16
            reasons.append(
                f"ABI-sensitive {change_type} bump affects {len(aur_dependents)} foreign/AUR package(s): "
                + ", ".join(aur_dependents[:5])
                + ("..." if len(aur_dependents) > 5 else "")
            )

    for rule in matched_rules:
        if rule.reason:
            reasons.append(rule.reason)

    if change_type == "downgrade":
        reasons.append(f"Package version is downgrading ({update.old_version} -> {update.new_version}).")
    elif change_type in ("major", "epoch_bump"):
        reasons.append(f"Major/epoch version jump ({update.old_version} -> {update.new_version}).")
    elif change_type == "minor" and base_score >= 20:
        reasons.append(f"Minor version release ({update.old_version} -> {update.new_version}).")

    if rev_dep_count >= 15:
        reasons.append(f"High reverse-dependency blast radius ({rev_dep_count} installed dependents).")

    total_score = min(100, base_score + change_weight + blast_bonus + aur_bonus)
    risk_level = _score_to_package_level(total_score)

    reboot_flag = requires_reboot(update.name, categories)
    session_flag = any(rule.session_trigger for rule in matched_rules)
    services: list[str] = []
    if update.name in SERVICE_RESTART_MAP:
        services.append(SERVICE_RESTART_MAP[update.name])

    return PackageImpact(
        update=update,
        change_type=change_type,
        risk_level=risk_level,
        risk_score=total_score,
        categories=categories,
        reasons=reasons,
        reverse_dep_count=rev_dep_count,
        reboot_required=reboot_flag,
        session_restart=session_flag,
        services_to_restart=services,
        aur_dependents=aur_dependents,
    )


def _run_coherence_checks(
    updates: list[PackageUpdate],
    impacts: list[PackageImpact],
    installed: dict[str, InstalledPackage],
    posture: SystemPosture,
    news_alerts: list[NewsAlert],
) -> tuple[list[CoherenceAlert], list[str]]:
    alerts: list[CoherenceAlert] = []
    update_map = {u.name: u for u in updates}

    # 1. Kernel + Companion Module / Header Coherence
    updating_kernels = [u for u in updates if is_kernel_package(u.name)]
    for kernel_upd in updating_kernels:
        k_mm = _kernel_major_minor(kernel_upd.new_version)
        missing_companions: list[str] = []
        mismatched_companions: list[str] = []
        for comp_name in kernel_companion_packages(kernel_upd.name):
            comp_upd = update_map.get(comp_name)
            if comp_upd is None:
                if comp_name in installed:
                    missing_companions.append(comp_name)
            else:
                comp_mm = _kernel_major_minor(comp_upd.new_version)
                if comp_mm != k_mm:
                    mismatched_companions.append(
                        f"{comp_name} ({comp_upd.new_version} vs {kernel_upd.new_version})"
                    )

        if missing_companions or mismatched_companions:
            parts: list[str] = []
            if missing_companions:
                parts.append("not in update set: " + ", ".join(missing_companions))
            if mismatched_companions:
                parts.append("version mismatch: " + ", ".join(mismatched_companions))
            alerts.append(
                CoherenceAlert(
                    code="KERNEL_MODULE_DESYNC",
                    severity=RiskLevel.CRITICAL,
                    title=f"Kernel/module desync risk for {kernel_upd.name}",
                    details=(
                        f"{kernel_upd.name} is updating to {kernel_upd.new_version}, but installed "
                        f"companion package(s) are out of sync ({'; '.join(parts)}). "
                        "Booting with mismatched out-of-tree modules (e.g. NVIDIA or ZFS) can fail display/boot."
                    ),
                    affected_packages=[kernel_upd.name, *missing_companions],
                    remediation=(
                        "Refresh mirrors (`sudo cachyos-rate-mirrors` or `pacman -Syu`) and wait until "
                        "both kernel and companion module packages share the same version before upgrading."
                    ),
                )
            )

    # Reverse check: companion module updates without its installed kernel
    for k_name in posture.installed_kernels:
        if k_name in update_map:
            continue
        k_inst = installed.get(k_name)
        if not k_inst:
            continue
        k_mm = _kernel_major_minor(k_inst.version)
        for comp_name in kernel_companion_packages(k_name):
            comp_upd = update_map.get(comp_name)
            if comp_upd and _kernel_major_minor(comp_upd.new_version) != k_mm:
                alerts.append(
                    CoherenceAlert(
                        code="KERNEL_MODULE_DESYNC",
                        severity=RiskLevel.CRITICAL,
                        title=f"Companion module {comp_name} ahead of {k_name}",
                        details=(
                            f"{comp_name} updates to {comp_upd.new_version}, while {k_name} remains on "
                            f"{k_inst.version}."
                        ),
                        affected_packages=[comp_name, k_name],
                        remediation="Perform a full synchronized `sudo pacman -Syu` once all mirrors sync.",
                    )
                )

    # 2. Running kernel update warning
    running_updates = [u.name for u in updating_kernels if _kernel_matches_running(u.name, posture.running_kernel)]
    if running_updates:
        alerts.append(
            CoherenceAlert(
                code="RUNNING_KERNEL_UPDATE",
                severity=RiskLevel.HIGH,
                title="Active running kernel will be replaced on disk",
                details=(
                    f"Running kernel ({posture.running_kernel}) matches updating package(s): "
                    + ", ".join(running_updates)
                    + ". On Arch/CachyOS, loading new kernel modules or mounting new filesystems may fail until reboot."
                ),
                affected_packages=running_updates,
                remediation="Plan an immediate reboot after the transaction completes.",
            )
        )

    # 3. DKMS modules + kernel update
    if updating_kernels and posture.dkms_packages:
        missing_headers = [
            f"{k.name}-headers"
            for k in updating_kernels
            if f"{k.name}-headers" not in installed and f"{k.name}-headers" not in update_map
        ]
        if missing_headers:
            alerts.append(
                CoherenceAlert(
                    code="DKMS_MISSING_HEADERS",
                    severity=RiskLevel.CRITICAL,
                    title="DKMS modules installed without matching kernel headers",
                    details=(
                        f"DKMS package(s) ({', '.join(posture.dkms_packages)}) need kernel headers to rebuild "
                        f"for updating kernels, but {', '.join(missing_headers)} is missing."
                    ),
                    affected_packages=[*posture.dkms_packages, *missing_headers],
                    remediation=f"Install matching headers first: `sudo pacman -S {' '.join(missing_headers)}`",
                )
            )
        else:
            alerts.append(
                CoherenceAlert(
                    code="DKMS_REBUILD_EXPECTED",
                    severity=RiskLevel.MODERATE,
                    title="DKMS kernel modules will rebuild during update",
                    details=(
                        f"Updating kernel(s) will trigger DKMS compilation for: {', '.join(posture.dkms_packages)}."
                    ),
                    affected_packages=[u.name for u in updating_kernels] + posture.dkms_packages,
                    remediation="Watch `dkms` ALPM hook output for build errors before rebooting.",
                )
            )

    # 4. ABI-sensitive updates affecting AUR/foreign packages
    aur_candidates: set[str] = set()
    abi_triggers: list[str] = []
    for imp in impacts:
        if imp.update.name in ABI_SENSITIVE_PACKAGES and imp.aur_dependents:
            minor_sensitive = ABI_SENSITIVE_PACKAGES[imp.update.name]
            if imp.change_type in ("major", "epoch_bump") or (minor_sensitive and imp.change_type == "minor"):
                abi_triggers.append(f"{imp.update.name} ({imp.change_type})")
                aur_candidates.update(imp.aur_dependents)

    if aur_candidates:
        sorted_aur = sorted(aur_candidates)
        alerts.append(
            CoherenceAlert(
                code="ABI_AUR_REBUILD",
                severity=RiskLevel.HIGH,
                title="Foreign/AUR packages may require rebuild after ABI bump",
                details=(
                    f"ABI-sensitive update(s) {', '.join(abi_triggers)} affect installed foreign package(s): "
                    + ", ".join(sorted_aur[:10])
                    + ("..." if len(sorted_aur) > 10 else "")
                ),
                affected_packages=sorted_aur,
                remediation="Rebuild affected AUR packages after updating (e.g. `yay -S --rebuild <pkg>` or `paru -S --rebuild <pkg>`).",
            )
        )
    else:
        sorted_aur = []

    # 5. Downgrades
    downgrades = [imp.update.name for imp in impacts if imp.change_type == "downgrade"]
    if downgrades:
        alerts.append(
            CoherenceAlert(
                code="PACKAGE_DOWNGRADE",
                severity=RiskLevel.HIGH,
                title=f"{len(downgrades)} package downgrade(s) detected",
                details="Pending list contains version downgrades: " + ", ".join(downgrades),
                affected_packages=downgrades,
                remediation="Verify mirror synchronization (`cachyos-rate-mirrors`) and `/etc/pacman.conf` repo order before proceeding.",
            )
        )

    # 6. Keyring update
    keyrings = [u.name for u in updates if u.name in ("archlinux-keyring", "cachyos-keyring")]
    if keyrings:
        alerts.append(
            CoherenceAlert(
                code="KEYRING_UPDATE",
                severity=RiskLevel.MODERATE,
                title="PGP keyring package(s) included in update",
                details=f"Keyring package(s) updating: {', '.join(keyrings)}.",
                affected_packages=keyrings,
                remediation=f"If pacman reports PGP signature errors, update keyrings first: `sudo pacman -Sy {' '.join(keyrings)}`",
            )
        )

    # 7. News manual intervention
    manual_news = [n for n in news_alerts if n.manual_intervention]
    if manual_news:
        alerts.append(
            CoherenceAlert(
                code="NEWS_INTERVENTION",
                severity=RiskLevel.CRITICAL,
                title="Upstream news indicates manual intervention may be required",
                details="; ".join(n.title for n in manual_news[:3]),
                affected_packages=sorted({pkg for n in manual_news for pkg in n.matched_packages}),
                remediation="Read the linked Arch/CachyOS news announcement(s) before running `pacman -Syu`.",
            )
        )

    # 8. Large transaction volume
    high_crit_count = sum(1 for i in impacts if i.risk_level >= RiskLevel.HIGH)
    if len(updates) >= 150 or high_crit_count >= 15:
        alerts.append(
            CoherenceAlert(
                code="LARGE_TRANSACTION",
                severity=RiskLevel.MODERATE,
                title="Large rolling-release transaction batch",
                details=f"{len(updates)} total updates ({high_crit_count} high/critical) queued in one transaction.",
                affected_packages=[],
                remediation="Run the upgrade from a dedicated terminal/tmux session on AC power and review `.pacnew` files afterward.",
            )
        )

    # 9. Pacnew backlog with core/boot updates
    if posture.pacnew_count > 0 and any(
        "core_system" in i.categories or "boot_initramfs" in i.categories for i in impacts
    ):
        alerts.append(
            CoherenceAlert(
                code="PACNEW_BACKLOG",
                severity=RiskLevel.LOW,
                title=f"{posture.pacnew_count} unmerged .pacnew/.pacsave file(s) in /etc",
                details="Pending core or boot updates may add more configuration diffs while unmerged files already exist.",
                affected_packages=[],
                remediation="Run `DIFFPROG=meld pacdiff` or inspect `/etc/*.pacnew` before/after upgrading.",
            )
        )

    return alerts, sorted_aur


def analyze_updates(
    updates: list[PackageUpdate],
    installed: dict[str, InstalledPackage],
    posture: SystemPosture,
    hook_matches: list[HookMatch] | None = None,
    news_alerts: list[NewsAlert] | None = None,
    data_source: str = "pacman -Qu",
    warnings: list[str] | None = None,
) -> ImpactReport:
    """Analyze pending updates against local package DB and CachyOS posture."""
    hook_matches = hook_matches or []
    news_alerts = news_alerts or []
    warnings = list(warnings or [])

    impacts = [_analyze_single_package(u, installed) for u in updates]
    impacts.sort(key=lambda item: (-item.risk_score, item.update.name))

    coherence_alerts, aur_rebuild_candidates = _run_coherence_checks(
        updates=updates,
        impacts=impacts,
        installed=installed,
        posture=posture,
        news_alerts=news_alerts,
    )

    counts_by_level: dict[str, int] = {level.value: 0 for level in RiskLevel}
    category_counter: Counter[str] = Counter()
    for imp in impacts:
        counts_by_level[imp.risk_level.value] += 1
        for cat in imp.categories:
            category_counter[cat] += 1

    # Compute overall score breakdown
    if not impacts:
        score_breakdown = {
            "max_package_risk": 0,
            "coherence_alerts": 0,
            "critical_volume": 0,
            "snapshot_gap": 0,
            "news_intervention": 0,
        }
        overall_score = 0
    else:
        max_pkg = max(i.risk_score for i in impacts)
        max_pkg_component = round(max_pkg * 0.42)

        alert_weights = {
            RiskLevel.CRITICAL: 25,
            RiskLevel.HIGH: 14,
            RiskLevel.MODERATE: 6,
            RiskLevel.LOW: 2,
        }
        coherence_component = min(
            35,
            sum(alert_weights[a.severity] for a in coherence_alerts if a.code != "NEWS_INTERVENTION"),
        )

        volume_raw = (
            counts_by_level["CRITICAL"] * 7
            + counts_by_level["HIGH"] * 4
            + counts_by_level["MODERATE"] * 1
        )
        volume_component = min(15, volume_raw)

        news_component = 12 if any(n.manual_intervention for n in news_alerts) else 0

        preliminary_score = max_pkg_component + coherence_component + volume_component + news_component
        snapshot_component = 0
        if not posture.has_automatic_snapshots and (
            preliminary_score >= 45
            or counts_by_level["CRITICAL"] > 0
            or any(a.severity >= RiskLevel.HIGH for a in coherence_alerts)
        ):
            snapshot_component = 10
            coherence_alerts.append(
                CoherenceAlert(
                    code="NO_SNAPSHOT_PROTECTION",
                    severity=RiskLevel.HIGH,
                    title="No automatic pre/post update snapshots detected",
                    details=(
                        "This transaction carries significant risk, but neither `snapper`+`snap-pac` "
                        "nor `timeshift` was detected on the host."
                    ),
                    affected_packages=[],
                    remediation="Create a manual snapshot or Timeshift/Btrfs backup before running `pacman -Syu`.",
                )
            )

        score_breakdown = {
            "max_package_risk": max_pkg_component,
            "coherence_alerts": coherence_component,
            "critical_volume": volume_component,
            "snapshot_gap": snapshot_component,
            "news_intervention": news_component,
        }
        overall_score = min(100, sum(score_breakdown.values()))

    overall_level = _score_to_overall_level(overall_score)
    coherence_alerts.sort(key=lambda a: (-a.severity.rank, a.code))

    reboot_required = any(i.reboot_required for i in impacts)
    session_restart = any(i.session_restart for i in impacts)
    services_to_restart = sorted({svc for i in impacts for svc in i.services_to_restart})

    pre_checklist, commands, post_checklist = _build_checklists(
        updates=updates,
        overall_level=overall_level,
        posture=posture,
        coherence_alerts=coherence_alerts,
        reboot_required=reboot_required,
        session_restart=session_restart,
        services_to_restart=services_to_restart,
        aur_rebuild_candidates=aur_rebuild_candidates,
    )

    return ImpactReport(
        generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
        data_source=data_source,
        system_posture=posture,
        overall_risk_level=overall_level,
        overall_risk_score=overall_score,
        score_breakdown=score_breakdown,
        total_packages=len(updates),
        counts_by_level=counts_by_level,
        counts_by_category=dict(sorted(category_counter.items(), key=lambda kv: (-kv[1], kv[0]))),
        package_impacts=impacts,
        coherence_alerts=coherence_alerts,
        hook_matches=hook_matches,
        news_alerts=news_alerts,
        reboot_required=reboot_required,
        session_restart_recommended=session_restart,
        services_to_restart=services_to_restart,
        aur_rebuild_candidates=aur_rebuild_candidates,
        pre_update_checklist=pre_checklist,
        recommended_commands=commands,
        post_update_checklist=post_checklist,
        warnings=warnings,
    )


def _build_checklists(
    updates: list[PackageUpdate],
    overall_level: RiskLevel,
    posture: SystemPosture,
    coherence_alerts: list[CoherenceAlert],
    reboot_required: bool,
    session_restart: bool,
    services_to_restart: list[str],
    aur_rebuild_candidates: list[str],
) -> tuple[list[str], list[str], list[str]]:
    if not updates:
        return (
            ["System is already up to date; no pre-update actions needed."],
            [],
            [],
        )

    pre: list[str] = []
    cmds: list[str] = []
    post: list[str] = []

    alert_codes = {a.code for a in coherence_alerts}

    if "KERNEL_MODULE_DESYNC" in alert_codes:
        pre.append("STOP and refresh mirrors before upgrading — kernel and module packages are currently desynced.")
        cmds.append("sudo cachyos-rate-mirrors")

    if "NEWS_INTERVENTION" in alert_codes:
        pre.append("Review the matched Arch/CachyOS news announcement(s) for manual upgrade steps.")

    if posture.has_automatic_snapshots:
        pre.append("Automatic snapshot hooks detected (`snap-pac` / `timeshift`); verify free space on root volume.")
    elif overall_level >= RiskLevel.MODERATE:
        pre.append("Create a manual filesystem snapshot or backup before applying updates.")

    if "KEYRING_UPDATE" in alert_codes:
        keyrings = [u.name for u in updates if u.name in ("archlinux-keyring", "cachyos-keyring")]
        if keyrings:
            cmds.append(f"sudo pacman -Sy {' '.join(keyrings)}  # if PGP errors occur")

    cmds.append("sudo pacman -Syu")

    if aur_rebuild_candidates:
        post.append(
            "Rebuild ABI-affected foreign/AUR package(s): " + ", ".join(aur_rebuild_candidates[:8])
        )
        cmds.append(f"yay -S --rebuild {' '.join(aur_rebuild_candidates[:8])}")

    if reboot_required:
        post.append("Reboot the system so the new kernel, microcode, initramfs, or GPU driver modules load cleanly.")
        cmds.append("systemctl reboot")
    elif session_restart:
        post.append("Log out and back in (or restart compositor/display manager) for graphics/desktop changes.")

    if services_to_restart and not reboot_required:
        post.append("Restart updated system services: " + ", ".join(services_to_restart))
        cmds.append("sudo systemctl restart " + " ".join(services_to_restart))

    if posture.pacnew_count > 0:
        post.append(f"Merge pending configuration diffs ({posture.pacnew_count} .pacnew/.pacsave file(s) detected).")
        cmds.append("sudo DIFFPROG=vimdiff pacdiff")

    return pre, cmds, post
