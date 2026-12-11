# AGENTS.md

Project guidance for AI coding agents working inside `CachyOS-Update-Impact-Analyzer`.

## Architecture Overview

- Zero third-party runtime dependencies: `src/cachyos_impact/` and `.agents/skills/*/scripts/` must use **Python 3.11+ standard library** only.
- Read-only by design: `cachy-impact` inspects `pacman`, `checkupdates`, `expac`, `/etc/pacman.conf`, `/usr/share/libalpm/hooks`, and `/proc/mounts` without modifying system packages or databases.
- **Never** run `pacman -Syu`, `yay -Syu`, `paru -Syu`, `snapper rollback`, or `mkinitcpio -P` automatically unless the user explicitly instructs you to modify the live system.

## Key Modules

- `src/cachyos_impact/versioning.py`: Pure-Python Arch/ALPM `vercmp` comparator and change classifier (`downgrade`, `epoch_bump`, `major`, `minor`, `patch`, `rebuild_only`).
- `src/cachyos_impact/rules.py`: CachyOS/Arch category weights, kernel/companion package helpers, ABI-sensitive runtimes, and systemd service mappings.
- `src/cachyos_impact/pacman.py`: Safe subprocess collectors (`checkupdates`, `pacman -Qu`, `expac`, `pacman -Qi`, `pacman -Qm`) with CachyOS repo priority deduplication (`cachyos-znver4` > `cachyos-v4` > `cachyos-v3` > `cachyos` > `core`/`extra`).
- `src/cachyos_impact/system_info.py`: Host posture detection (CachyOS repo tier, bootloader, initramfs, root FS, Snapper/`snap-pac`/Timeshift, DKMS, `.pacnew` count).
- `src/cachyos_impact/hooks.py`: ALPM `.hook` parser and trigger predictor.
- `src/cachyos_impact/news.py`: Arch Linux News RSS & JSON parser with word-boundary package matching.
- `src/cachyos_impact/analyzer.py`: Risk scoring engine and cross-package coherence checks.
- `src/cachyos_impact/formatters.py`: Terminal, Markdown, JSON, and standalone HTML formatters.
- `src/cachyos_impact/cli.py`: CLI entrypoint (`analyze`, `check-package`, `doctor`, `history`).

## Workspace Skills (`.agents/skills/`)

- `cachyos-preflight-audit`: Run read-only `doctor` + `analyze` pre-flight audits and interpret risk scores before updating.
- `cachyos-recovery-planner`: Guide Btrfs snapshot rollbacks (`snapper`, `grub-btrfs`, `limine`), `cachy-chroot`, and kernel/NVIDIA repair.
- `cachyos-aur-abi-checker`: Inspect foreign/AUR packages for broken `.so` links or stale Python site-packages after ABI bumps.
- `cachyos-rule-authoring`: Add or update package rules, ABI entries, and coherence checks with unit tests.

## Verification Commands

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m cachyos_impact doctor
PYTHONPATH=src python3 -m cachyos_impact --offline
```
