# CachyOS Update Impact Analyzer (`cachy-impact`)

A zero-dependency pre-flight risk, ABI, kernel/module coherence, and ALPM hook analyzer tailored for **CachyOS** and **Arch Linux**.

Before you run `sudo pacman -Syu`, `cachy-impact` inspects pending updates alongside your live host posture to surface hidden hazards—such as kernel/NVIDIA module desyncs, missing DKMS headers, ABI bumps affecting AUR packages, missing snapshot hooks, and upstream manual-intervention notices.

## Features

- **CachyOS-Aware System Posture Detection**: Automatically detects CachyOS optimization tiers (`znver4`, `x86-64-v4`, `x86-64-v3`, `cachyos-generic`), installed kernels (`linux-cachyos`, `linux-cachyos-lts`, etc.), bootloaders (`limine`, `grub`, `systemd-boot`, `refind`), initramfs (`mkinitcpio`, `dracut`, `booster`), Btrfs snapshot protection (`snapper`, `snap-pac`, `grub-btrfs`, `limine-snapper-sync`, `timeshift`), and `.pacnew` backlog.
- **Cross-Package Coherence Checks**:
  - `KERNEL_MODULE_DESYNC`: Flags when `linux-cachyos*` updates without matching `*-nvidia*`, `*-zfs`, or `*-headers` versions.
  - `RUNNING_KERNEL_UPDATE`: Warns when the currently booted kernel (`uname -r`) will be replaced on disk.
  - `DKMS_MISSING_HEADERS` / `DKMS_REBUILD_EXPECTED`: Validates DKMS out-of-tree modules against installed/updating kernel headers.
  - `ABI_AUR_REBUILD`: Detects minor/major bumps in ABI-sensitive libraries (`python`, `icu`, `boost-libs`, `qt6-base`, `llvm-libs`, `hyprland`, `aquamarine`, etc.) that foreign/AUR packages depend on.
  - `PACKAGE_DOWNGRADE`, `KEYRING_UPDATE`, `NO_SNAPSHOT_PROTECTION`, `LARGE_TRANSACTION`, `NEWS_INTERVENTION`, and `PACNEW_BACKLOG`.
- **Pure-Python ALPM `vercmp` Engine**: Handles epochs, CachyOS decimal `pkgrel` values (e.g. `1.0-1.1 -> 1.0-1.2`), pre-release suffixes, and change classification (`downgrade`, `epoch_bump`, `major`, `minor`, `patch`, `rebuild_only`).
- **ALPM Hook Prediction**: Scans `/usr/share/libalpm/hooks` and `/etc/pacman.d/hooks` to preview hooks likely to run during the transaction.
- **Native Qt6 Desktop App (`cachy-impact gui` / `cachy-impact-gui`)**: CachyOS-styled PySide6 desktop application with sidebar navigation across Overview, Pending Packages, Hooks & Configs (`.pacnew` files & ALPM hooks), System Health, and Audit History, plus standalone `.html`/`.md`/`.json` report export.
- **Foreign/AUR ABI Scanner (`cachy-impact aur-check`)**: Inspects installed foreign/AUR packages via `ldd` and Python `site-packages` paths for broken `.so` links or stale Python versions.
- **Multiple Output Formats & CI Gate**: Renders ANSI terminal reports, GitHub-flavored Markdown, structured JSON, and standalone interactive dark-mode HTML reports. Supports `--fail-on {low,moderate,high,critical}` (exit code `2`) for automation.

## Installation

### Run Directly from Source (Zero Dependencies)

```bash
git clone https://github.com/Sancho-soft/CachyOS-Update-Impact-Analyzer.git
cd CachyOS-Update-Impact-Analyzer
PYTHONPATH=src python3 -m cachyos_impact --offline
```

### Install Locally with `pip` or `PKGBUILD`

```bash
pip install .
cachy-impact --help
```

Or build a native Arch/CachyOS package using `packaging/PKGBUILD`.

## Desktop App & CLI Usage

```bash
# Launch the native Qt6 desktop application (requires pyside6)
cachy-impact gui

# Audit live pending updates (uses checkupdates, falls back to pacman -Qu)
cachy-impact

# Offline audit using local sync DB only
cachy-impact --offline --verbose

# Include foreign/AUR updates and Arch Linux News RSS matching
cachy-impact --aur --fetch-news

# Analyze a saved update list and generate an interactive HTML report
cachy-impact analyze --input examples/sample_high_risk_kernel_desync.txt \
  --format html --output /tmp/impact-report.html --fail-on high

# Check system update readiness (repos, kernels, snapshots, .pacnew files)
cachy-impact doctor

# Scan foreign/AUR packages for broken shared libraries or stale Python site-packages
cachy-impact aur-check

# Inspect the risk profile and dependents of a single package
cachy-impact check-package python 3.14.10-1 3.15.0-1

# Save and browse historical risk assessments
cachy-impact analyze --offline --save-history
cachy-impact history
```

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Success (or risk below `--fail-on` threshold). |
| `1` | Invalid arguments or missing input file. |
| `2` | Overall risk met or exceeded `--fail-on` threshold. |

## Development & Testing

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)
