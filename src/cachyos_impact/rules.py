"""CachyOS & Arch Linux package classification rules, risk weights, and mappings."""

from __future__ import annotations

from dataclasses import dataclass
from fnmatch import fnmatch


@dataclass(frozen=True, slots=True)
class CategoryRule:
    """Defines a package impact category and its matching patterns."""

    name: str
    label: str
    base_weight: int
    patterns: tuple[str, ...]
    exclude_patterns: tuple[str, ...] = ()
    reboot_trigger: bool = False
    session_trigger: bool = False
    reason: str = ""


CATEGORY_RULES: tuple[CategoryRule, ...] = (
    CategoryRule(
        name="kernel",
        label="Kernel & Microcode",
        base_weight=32,
        patterns=(
            "linux",
            "linux-lts",
            "linux-zen",
            "linux-hardened",
            "linux-cachyos",
            "linux-cachyos-*",
            "amd-ucode",
            "intel-ucode",
            "linux-firmware",
            "linux-firmware-*",
        ),
        exclude_patterns=(
            "*-headers",
            "*-docs",
            "*-nvidia*",
            "*-zfs",
            "*-api-headers",
        ),
        reboot_trigger=True,
        reason="Kernel or CPU microcode change requires reboot to load new modules/microcode.",
    ),
    CategoryRule(
        name="gpu_driver",
        label="GPU & Graphics Stack",
        base_weight=28,
        patterns=(
            "linux-*-nvidia*",
            "nvidia",
            "nvidia-*",
            "lib32-nvidia*",
            "mesa",
            "mesa-*",
            "lib32-mesa",
            "vulkan-*",
            "lib32-vulkan-*",
            "xf86-video-*",
            "rocm-*",
            "cuda",
            "cuda-*",
        ),
        reboot_trigger=False,
        session_trigger=True,
        reason="GPU driver or Mesa update can break active graphics/OpenGL/Vulkan contexts until restart.",
    ),
    CategoryRule(
        name="boot_initramfs",
        label="Bootloader, Initramfs & Snapshots",
        base_weight=30,
        patterns=(
            "grub",
            "grub-btrfs*",
            "grub-hook",
            "limine",
            "limine-*",
            "refind",
            "efibootmgr",
            "mkinitcpio",
            "mkinitcpio-*",
            "dracut",
            "booster",
            "cachyos-hooks",
            "snapper",
            "snap-pac",
            "btrfs-progs",
        ),
        reboot_trigger=True,
        reason="Bootloader or initramfs tooling affects early boot and recovery snapshot integration.",
    ),
    CategoryRule(
        name="core_system",
        label="Core System & Security",
        base_weight=28,
        patterns=(
            "glibc",
            "lib32-glibc",
            "gcc-libs",
            "lib32-gcc-libs",
            "systemd",
            "systemd-libs",
            "systemd-sysvcompat",
            "openssl",
            "lib32-openssl",
            "pacman",
            "pacman-contrib",
            "archlinux-keyring",
            "cachyos-keyring",
            "dbus",
            "dbus-*",
            "polkit",
            "pam",
            "pambase",
            "shadow",
            "util-linux",
            "util-linux-libs",
            "cryptsetup",
            "lvm2",
            "kmod",
            "zfs-*",
            "linux-*-zfs",
        ),
        reboot_trigger=False,
        reason="Core system library, init, crypto, or package manager update with broad blast radius.",
    ),
    CategoryRule(
        name="dkms_module",
        label="Kernel Headers & DKMS",
        base_weight=24,
        patterns=(
            "dkms",
            "*-dkms",
            "linux-*-headers",
            "linux-headers",
            "linux-lts-headers",
            "linux-zen-headers",
        ),
        reboot_trigger=True,
        reason="DKMS module or kernel headers update triggers out-of-tree kernel module rebuilds.",
    ),
    CategoryRule(
        name="cachyos_stack",
        label="CachyOS Optimizations & Configs",
        base_weight=18,
        patterns=(
            "cachyos-*",
            "scx-scheds*",
            "ananicy-cpp",
            "chwd",
            "bpftune*",
        ),
        reason="CachyOS scheduler, tuning, hardware detection, or configuration package.",
    ),
    CategoryRule(
        name="abi_runtime",
        label="ABI & Shared Runtimes",
        base_weight=22,
        patterns=(
            "python",
            "perl",
            "icu",
            "boost-libs",
            "qt6-base",
            "qt5-base",
            "gtk4",
            "gtk3",
            "ffmpeg",
            "llvm-libs",
            "nodejs",
            "electron*",
            "aquamarine",
            "hyprutils",
            "hyprgraphics",
            "hyprlang",
        ),
        reason="Shared runtime/ABI library bump can break foreign/AUR packages compiled against old sonames.",
    ),
    CategoryRule(
        name="desktop_display",
        label="Desktop, Wayland & Audio",
        base_weight=20,
        patterns=(
            "wayland",
            "xorg-server",
            "xorg-xwayland",
            "hyprland",
            "kwin",
            "plasma-workspace",
            "gnome-shell",
            "mutter",
            "sway",
            "niri",
            "sddm",
            "gdm",
            "greetd",
            "ly",
            "pipewire",
            "wireplumber",
            "xdg-desktop-portal*",
        ),
        session_trigger=True,
        reason="Display server, compositor, login manager, or audio daemon update recommends session restart.",
    ),
    CategoryRule(
        name="networking_security",
        label="Networking & Firewall",
        base_weight=18,
        patterns=(
            "networkmanager",
            "iwd",
            "wpa_supplicant",
            "openssh",
            "ca-certificates*",
            "firewalld",
            "nftables",
            "iptables*",
            "wireguard-tools",
            "tailscale",
            "bluez",
            "bluez-utils",
        ),
        reason="Networking or authentication service update may require daemon restart.",
    ),
)


REBOOT_EXACT_PACKAGES: frozenset[str] = frozenset(
    {
        "systemd",
        "glibc",
        "cryptsetup",
        "lvm2",
        "btrfs-progs",
        "amd-ucode",
        "intel-ucode",
        "mkinitcpio",
        "dracut",
        "booster",
        "grub",
        "limine",
        "nvidia",
        "nvidia-open",
        "nvidia-dkms",
        "nvidia-open-dkms",
        "linux-cachyos-nvidia",
        "linux-cachyos-nvidia-open",
    }
)


SERVICE_RESTART_MAP: dict[str, str] = {
    "openssh": "sshd.service",
    "networkmanager": "NetworkManager.service",
    "iwd": "iwd.service",
    "docker": "docker.service",
    "containerd": "containerd.service",
    "libvirt": "libvirtd.service",
    "bluez": "bluetooth.service",
    "cups": "cups.service",
    "nginx": "nginx.service",
    "caddy": "caddy.service",
    "postgresql": "postgresql.service",
    "mariadb": "mariadb.service",
    "redis": "redis.service",
    "tailscale": "tailscaled.service",
    "firewalld": "firewalld.service",
    "nftables": "nftables.service",
    "ananicy-cpp": "ananicy-cpp.service",
    "power-profiles-daemon": "power-profiles-daemon.service",
    "upower": "upower.service",
}


# Map ABI-sensitive package name -> whether minor version bumps trigger rebuild warnings
# True = minor/major/epoch bump threatens ABI; False = major/epoch bump only
ABI_SENSITIVE_PACKAGES: dict[str, bool] = {
    "python": True,
    "perl": True,
    "icu": True,
    "boost-libs": True,
    "qt6-base": True,
    "qt5-base": True,
    "ffmpeg": True,
    "llvm-libs": True,
    "aquamarine": True,
    "hyprutils": True,
    "hyprgraphics": True,
    "hyprlang": True,
    "hyprland": True,
    "openssl": False,
    "glibc": False,
    "gtk4": False,
    "nodejs": False,
    "protobuf": True,
    "abseil-cpp": True,
}


CHANGE_TYPE_WEIGHTS: dict[str, int] = {
    "downgrade": 22,
    "epoch_bump": 18,
    "major": 16,
    "minor": 8,
    "patch": 2,
    "rebuild_only": 0,
    "unchanged": 0,
}


_KERNEL_BASE_NAMES: tuple[str, ...] = (
    "linux",
    "linux-lts",
    "linux-zen",
    "linux-hardened",
)


def is_kernel_package(pkg_name: str) -> bool:
    """Return True if pkg_name is an installable Linux kernel package (not headers/modules/firmware)."""
    if pkg_name in _KERNEL_BASE_NAMES:
        return True
    if pkg_name == "linux-cachyos":
        return True
    if pkg_name.startswith("linux-cachyos-"):
        excluded_suffixes = ("-headers", "-docs", "-nvidia", "-nvidia-open", "-zfs", "-api-headers")
        return not pkg_name.endswith(excluded_suffixes)
    return False


def kernel_companion_packages(kernel_pkg: str) -> tuple[str, ...]:
    """Return expected companion header/module package names for a given kernel package."""
    return (
        f"{kernel_pkg}-headers",
        f"{kernel_pkg}-nvidia",
        f"{kernel_pkg}-nvidia-open",
        f"{kernel_pkg}-zfs",
    )


def match_package_categories(pkg_name: str) -> list[CategoryRule]:
    """Return all CategoryRule entries matching a package name."""
    matched: list[CategoryRule] = []
    for rule in CATEGORY_RULES:
        if any(fnmatch(pkg_name, pat) for pat in rule.exclude_patterns):
            continue
        if any(fnmatch(pkg_name, pat) for pat in rule.patterns):
            matched.append(rule)
    return matched


def requires_reboot(pkg_name: str, categories: list[str]) -> bool:
    """Determine if updating pkg_name warrants a system reboot."""
    if "kernel" in categories or "dkms_module" in categories:
        return True
    if pkg_name in REBOOT_EXACT_PACKAGES:
        return True
    if pkg_name.startswith("linux-") and ("-nvidia" in pkg_name or pkg_name.endswith("-zfs")):
        return True
    return False
