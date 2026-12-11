"""Host CachyOS/Arch system posture detection."""

from __future__ import annotations

import os
import platform
from pathlib import Path

from typing import Any

from .models import InstalledPackage, SystemPosture
from .rules import is_kernel_package, kernel_companion_packages


def _detect_distro(os_release_path: str = "/etc/os-release") -> str:
    path = Path(os_release_path)
    if not path.is_file():
        return platform.system() or "Linux"
    try:
        data: dict[str, str] = {}
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip().strip('"').strip("'")
        return data.get("PRETTY_NAME") or data.get("NAME") or "Linux"
    except OSError:
        return "Linux"


def _detect_cachyos_tier(repo_priority: list[str]) -> str:
    joined = " ".join(repo_priority).lower()
    if "cachyos-znver4" in joined:
        return "znver4"
    if "cachyos-v4" in joined:
        return "x86-64-v4"
    if "cachyos-v3" in joined:
        return "x86-64-v3"
    if any(r.startswith("cachyos") for r in repo_priority):
        return "cachyos-generic"
    if repo_priority:
        return "arch-standard"
    return "unknown"


def _detect_root_fs(mounts_path: str = "/proc/mounts") -> str:
    path = Path(mounts_path)
    if not path.is_file():
        return "unknown"
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1] == "/":
                return parts[2]
            if len(parts) >= 2 and parts[0] == "/":
                return parts[1]
    except OSError:
        pass
    return "unknown"


def _detect_bootloader(installed: dict[str, InstalledPackage]) -> str:
    if "limine" in installed or Path("/boot/limine.conf").exists() or Path("/boot/limine/limine.conf").exists():
        return "limine"
    if "grub" in installed or Path("/boot/grub/grub.cfg").exists():
        return "grub"
    if Path("/boot/loader/loader.conf").exists() or Path("/efi/loader/loader.conf").exists():
        return "systemd-boot"
    if "refind" in installed or Path("/boot/EFI/refind").exists():
        return "refind"
    return "unknown"


def _detect_initramfs(installed: dict[str, InstalledPackage]) -> str:
    if "mkinitcpio" in installed or Path("/etc/mkinitcpio.conf").is_file():
        return "mkinitcpio"
    if "dracut" in installed or Path("/etc/dracut.conf").is_file():
        return "dracut"
    if "booster" in installed or Path("/etc/booster.yaml").is_file():
        return "booster"
    return "unknown"


def _find_pacnew_files(etc_dir: str = "/etc", max_depth: int = 3) -> list[str]:
    root = Path(etc_dir)
    if not root.is_dir():
        return []
    found: list[str] = []
    root_depth = len(root.parts)
    try:
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda _err: None):
            current_depth = len(Path(dirpath).parts) - root_depth
            if current_depth >= max_depth:
                dirnames[:] = []
            for fname in filenames:
                if fname.endswith(".pacnew") or fname.endswith(".pacsave"):
                    found.append(str(Path(dirpath) / fname))
    except OSError:
        return sorted(found)
    return sorted(found)


def collect_system_posture(
    installed: dict[str, InstalledPackage],
    repo_priority: list[str],
) -> SystemPosture:
    """Inspect the live host to build a SystemPosture summary."""
    installed_kernels = sorted(name for name in installed if is_kernel_package(name))
    dkms_packages = sorted(name for name in installed if name.endswith("-dkms"))
    pacnew_files = _find_pacnew_files()

    return SystemPosture(
        distro=_detect_distro(),
        running_kernel=platform.release() or "Unknown",
        repo_priority=list(repo_priority),
        cachyos_tier=_detect_cachyos_tier(repo_priority),
        installed_kernels=installed_kernels,
        bootloader=_detect_bootloader(installed),
        initramfs=_detect_initramfs(installed),
        root_fs=_detect_root_fs(),
        has_snapper="snapper" in installed,
        has_snap_pac="snap-pac" in installed or "cachyos-snapper-support" in installed,
        has_grub_btrfs="grub-btrfs" in installed or "grub-btrfs-support" in installed,
        has_limine_snapper="limine-snapper-sync" in installed,
        has_timeshift="timeshift" in installed,
        dkms_packages=dkms_packages,
        pacnew_count=len(pacnew_files),
        pacnew_files=pacnew_files,
    )


def build_doctor_report(
    installed: dict[str, InstalledPackage],
    posture: SystemPosture,
) -> dict[str, Any]:
    """Run CachyOS update readiness checks and return structured posture + check statuses."""
    checks: list[dict[str, str]] = []
    repo_priority = posture.repo_priority

    cachy_repos = [r for r in repo_priority if r.startswith("cachyos")]
    if cachy_repos:
        checks.append(
            {
                "check": "cachyos_repos",
                "status": "OK",
                "detail": f"Tier={posture.cachyos_tier}; priority={', '.join(repo_priority[:6])}",
            }
        )
    else:
        checks.append(
            {
                "check": "cachyos_repos",
                "status": "WARN",
                "detail": "No CachyOS repositories found in pacman.conf.",
            }
        )

    if posture.has_automatic_snapshots:
        checks.append(
            {
                "check": "snapshots",
                "status": "OK",
                "detail": (
                    f"Automatic snapshots active (snapper={posture.has_snapper}, "
                    f"snap-pac={posture.has_snap_pac}, grub-btrfs={posture.has_grub_btrfs}, "
                    f"limine-snapper={posture.has_limine_snapper}, timeshift={posture.has_timeshift})"
                ),
            }
        )
    else:
        checks.append(
            {
                "check": "snapshots",
                "status": "WARN",
                "detail": "No automatic snapshot hook (`snap-pac` or `timeshift`) detected.",
            }
        )

    missing_headers: list[str] = []
    if posture.dkms_packages:
        for k in posture.installed_kernels:
            if is_kernel_package(k) and f"{k}-headers" not in installed:
                missing_headers.append(f"{k}-headers")
    if missing_headers:
        checks.append(
            {
                "check": "dkms_headers",
                "status": "WARN",
                "detail": f"DKMS installed ({', '.join(posture.dkms_packages)}) but missing: {', '.join(missing_headers)}",
            }
        )
    else:
        checks.append(
            {
                "check": "kernels",
                "status": "OK",
                "detail": f"Running={posture.running_kernel}; installed={', '.join(posture.installed_kernels) or 'none'}",
            }
        )

    desynced: list[str] = []
    for k in posture.installed_kernels:
        k_ver = installed[k].version if k in installed else ""
        for comp in kernel_companion_packages(k):
            if comp in installed and k_ver:
                c_ver = installed[comp].version
                if k_ver.split("-")[0] != c_ver.split("-")[0]:
                    desynced.append(f"{comp}={c_ver} vs {k}={k_ver}")
    checks.append(
        {
            "check": "kernel_companions",
            "status": "WARN" if desynced else "OK",
            "detail": "; ".join(desynced) if desynced else "Installed kernel companion packages match kernel versions.",
        }
    )

    checks.append(
        {
            "check": "pacnew_files",
            "status": "WARN" if posture.pacnew_count > 0 else "OK",
            "detail": f"{posture.pacnew_count} .pacnew/.pacsave file(s) found under /etc.",
        }
    )

    foreign_count = sum(1 for p in installed.values() if p.is_foreign)
    checks.append(
        {
            "check": "foreign_packages",
            "status": "INFO",
            "detail": f"{foreign_count} foreign/AUR package(s) installed.",
        }
    )

    return {
        "posture": posture.to_dict(),
        "checks": checks,
    }
