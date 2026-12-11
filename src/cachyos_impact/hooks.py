"""ALPM hook parser and matcher for predicting transaction triggers."""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch
from pathlib import Path

from .models import HookMatch
from .rules import is_kernel_package

DEFAULT_HOOK_DIRS: tuple[str, ...] = (
    "/usr/share/libalpm/hooks",
    "/etc/pacman.d/hooks",
)


@dataclass(slots=True)
class AlpmTrigger:
    trigger_type: str = ""
    targets: list[str] = field(default_factory=list)


@dataclass(slots=True)
class AlpmHookSpec:
    name: str
    path: str
    when: str = "PostTransaction"
    description: str = ""
    triggers: list[AlpmTrigger] = field(default_factory=list)


def parse_alpm_hook(path: Path) -> AlpmHookSpec | None:
    """Parse a single libalpm `.hook` file supporting repeated Trigger sections and Target keys."""
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None

    spec = AlpmHookSpec(name=path.name, path=str(path))
    current_section = ""
    current_trigger: AlpmTrigger | None = None

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip()
            current_section = section
            if section == "Trigger":
                current_trigger = AlpmTrigger()
                spec.triggers.append(current_trigger)
            else:
                current_trigger = None
            continue

        if "=" not in line:
            continue
        key, val = (part.strip() for part in line.split("=", 1))

        if current_section == "Trigger" and current_trigger is not None:
            if key == "Type":
                current_trigger.trigger_type = val
            elif key == "Target":
                current_trigger.targets.append(val)
        elif current_section == "Action":
            if key == "When":
                spec.when = val
            elif key == "Description":
                spec.description = val

    return spec


def _match_targets(candidate: str, targets: list[str]) -> bool:
    """Match a candidate name/path against ALPM Target globs including `!negation`."""
    positive_hit = False
    for pattern in targets:
        if pattern.startswith("!"):
            if fnmatch(candidate, pattern[1:]):
                return False
        else:
            if fnmatch(candidate, pattern):
                positive_hit = True
    return positive_hit


def _heuristic_paths_for_packages(updated_packages: list[str]) -> dict[str, list[str]]:
    """Map known system packages to representative ALPM Path trigger candidates."""
    mapping: dict[str, list[str]] = {}
    for pkg in updated_packages:
        paths: list[str] = []
        if is_kernel_package(pkg) or pkg.endswith("-headers") or "-nvidia" in pkg or pkg.endswith("-dkms"):
            paths.extend([f"usr/lib/modules/6.0-{pkg}/vmlinuz", f"boot/vmlinuz-{pkg}"])
        if pkg == "systemd" or pkg == "systemd-libs":
            paths.extend(["usr/lib/systemd/system/systemd-journald.service", "usr/lib/sysusers.d/systemd.conf"])
        if pkg == "glibc":
            paths.append("usr/lib/libc.so.6")
        if pkg == "ca-certificates" or pkg == "ca-certificates-utils":
            paths.append("usr/share/ca-certificates/trust-source/anchors/ca.crt")
        if pkg == "dkms":
            paths.append("usr/src/dkms-sample/dkms.conf")
        if paths:
            mapping[pkg] = paths
    return mapping


def scan_alpm_hooks(
    updated_packages: list[str],
    hook_dirs: tuple[str, ...] | list[str] = DEFAULT_HOOK_DIRS,
) -> list[HookMatch]:
    """Return ALPM hooks likely to fire for the given updated package list."""
    if not updated_packages:
        return []

    # Override semantics: hooks in later directories with the same filename replace earlier ones
    hooks_by_name: dict[str, Path] = {}
    for directory in hook_dirs:
        dir_path = Path(directory)
        if not dir_path.is_dir():
            continue
        try:
            for entry in sorted(dir_path.iterdir()):
                if entry.is_file() and entry.name.endswith(".hook"):
                    hooks_by_name[entry.name] = entry
        except OSError:
            continue

    path_heuristics = _heuristic_paths_for_packages(updated_packages)
    matches: list[HookMatch] = []

    for name in sorted(hooks_by_name):
        spec = parse_alpm_hook(hooks_by_name[name])
        if spec is None or not spec.triggers:
            continue

        matched_pkgs: list[str] = []
        for trigger in spec.triggers:
            if trigger.trigger_type == "Package":
                for pkg in updated_packages:
                    if pkg not in matched_pkgs and _match_targets(pkg, trigger.targets):
                        matched_pkgs.append(pkg)
            elif trigger.trigger_type == "Path":
                for pkg, candidate_paths in path_heuristics.items():
                    if pkg in matched_pkgs:
                        continue
                    if any(_match_targets(p, trigger.targets) for p in candidate_paths):
                        matched_pkgs.append(pkg)

        if matched_pkgs:
            matches.append(
                HookMatch(
                    name=spec.name,
                    path=spec.path,
                    when=spec.when,
                    description=spec.description or spec.name,
                    matched_packages=matched_pkgs,
                )
            )

    return matches
