"""Pacman, checkupdates, expac, and ALPM local database collectors."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

from .models import InstalledPackage, PackageUpdate

_UPDATE_LINE_RE = re.compile(
    r"^(?P<name>[A-Za-z0-9@._+-]+)\s+(?P<old>\S+)\s+->\s+(?P<new>\S+)(?:\s+\[(?P<tag>[^\]]+)\])?$"
)


def _run_cmd(
    args: list[str],
    timeout: int = 20,
    allowed_rcs: tuple[int, ...] = (0,),
) -> tuple[int, str, str]:
    """Execute a subprocess safely without shell interpolation."""
    try:
        proc = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError:
        return 127, "", f"Command not found: {args[0]}"
    except subprocess.TimeoutExpired:
        return 124, "", f"Command timed out after {timeout}s: {' '.join(args)}"
    except OSError as exc:
        return 1, "", str(exc)

    if proc.returncode not in allowed_rcs and proc.returncode != 0:
        return proc.returncode, proc.stdout, proc.stderr
    return proc.returncode, proc.stdout, proc.stderr


def parse_update_lines(text: str, default_source: str = "pacman") -> list[PackageUpdate]:
    """Parse update lines (`pkg old -> new`) or JSON array into PackageUpdate objects."""
    stripped = text.strip()
    if not stripped:
        return []

    if stripped.startswith("[") or stripped.startswith("{"):
        try:
            payload = json.loads(stripped)
            items = payload if isinstance(payload, list) else payload.get("updates", [])
            parsed_json: list[PackageUpdate] = []
            for item in items:
                if not isinstance(item, dict):
                    continue
                name = str(item.get("name", "")).strip()
                old_v = str(item.get("old_version", item.get("old", ""))).strip()
                new_v = str(item.get("new_version", item.get("new", ""))).strip()
                if name and old_v and new_v:
                    parsed_json.append(
                        PackageUpdate(
                            name=name,
                            old_version=old_v,
                            new_version=new_v,
                            repo=str(item.get("repo", "")),
                            source=str(item.get("source", default_source)),
                            download_size=int(item.get("download_size", 0) or 0),
                            description=str(item.get("description", "")),
                        )
                    )
            return parsed_json
        except (json.JSONDecodeError, TypeError, ValueError):
            pass

    updates: list[PackageUpdate] = []
    seen: set[str] = set()
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _UPDATE_LINE_RE.match(line)
        if not match:
            continue
        name = match.group("name")
        if name in seen:
            continue
        seen.add(name)
        updates.append(
            PackageUpdate(
                name=name,
                old_version=match.group("old"),
                new_version=match.group("new"),
                source=default_source,
            )
        )
    return updates


def get_repo_priority(pacman_conf_path: str = "/etc/pacman.conf") -> list[str]:
    """Return configured pacman repository priority order."""
    if shutil.which("pacman-conf"):
        rc, stdout, _ = _run_cmd(["pacman-conf", "--repo-list"], timeout=10)
        if rc == 0 and stdout.strip():
            return [line.strip() for line in stdout.splitlines() if line.strip()]

    repos: list[str] = []
    conf = Path(pacman_conf_path)
    if conf.is_file():
        try:
            for raw_line in conf.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if line.startswith("[") and line.endswith("]"):
                    section = line[1:-1].strip()
                    if section and section != "options":
                        repos.append(section)
        except OSError:
            pass
    return repos


def fetch_pending_updates(
    offline: bool = False,
    include_aur: bool = False,
) -> tuple[list[PackageUpdate], str, list[str]]:
    """Collect pending package updates from checkupdates/pacman and optionally AUR."""
    warnings: list[str] = []
    updates: list[PackageUpdate] = []
    data_source = "pacman -Qu"

    if not offline and shutil.which("checkupdates"):
        rc, stdout, stderr = _run_cmd(["checkupdates"], timeout=45, allowed_rcs=(0, 2))
        if rc == 0:
            updates = parse_update_lines(stdout, default_source="checkupdates")
            data_source = "checkupdates"
        elif rc == 2:
            # checkupdates exits 2 when zero updates are available
            updates = []
            data_source = "checkupdates"
        else:
            err_msg = stderr.strip().splitlines()[-1] if stderr.strip() else f"exit code {rc}"
            warnings.append(f"checkupdates failed ({err_msg}); fell back to local sync DB (`pacman -Qu`).")
            offline = True
    elif not offline and not shutil.which("checkupdates"):
        warnings.append("`checkupdates` binary not found; using local sync DB (`pacman -Qu`).")
        offline = True

    if offline:
        if shutil.which("pacman"):
            rc, stdout, stderr = _run_cmd(["pacman", "-Qu"], timeout=20, allowed_rcs=(0, 1))
            if rc in (0, 1):
                updates = parse_update_lines(stdout, default_source="pacman")
                data_source = "pacman -Qu"
            else:
                err_msg = stderr.strip() or f"exit code {rc}"
                warnings.append(f"`pacman -Qu` failed: {err_msg}")
        else:
            warnings.append("`pacman` binary not found on PATH; cannot query pending updates.")

    if include_aur:
        aur_helper = shutil.which("paru") or shutil.which("yay")
        if aur_helper:
            helper_name = Path(aur_helper).name
            rc, stdout, stderr = _run_cmd([aur_helper, "-Qua"], timeout=30, allowed_rcs=(0, 1))
            if rc in (0, 1):
                aur_updates = parse_update_lines(stdout, default_source=helper_name)
                existing = {u.name for u in updates}
                for item in aur_updates:
                    if item.name not in existing:
                        item.repo = "aur"
                        updates.append(item)
                if aur_updates:
                    data_source = f"{data_source} + {helper_name} -Qua"
            else:
                warnings.append(f"AUR query via `{helper_name} -Qua` failed: {stderr.strip()}")
        else:
            warnings.append("`--aur` requested, but neither `paru` nor `yay` is installed.")

    return updates, data_source, warnings


def enrich_with_sync_metadata(
    updates: list[PackageUpdate],
    repo_priority: list[str],
) -> None:
    """Enrich PackageUpdate objects in-place with repo, download size, and description via expac."""
    if not updates or not shutil.which("expac"):
        return

    pkg_names = [u.name for u in updates if u.source != "aur" and u.repo != "aur"]
    if not pkg_names:
        return

    priority_index = {repo: idx for idx, repo in enumerate(repo_priority)}
    best_by_name: dict[str, tuple[int, str, int, str]] = {}

    # Query in chunks to stay well under ARG_MAX
    chunk_size = 200
    for start in range(0, len(pkg_names), chunk_size):
        chunk = pkg_names[start : start + chunk_size]
        rc, stdout, _ = _run_cmd(
            ["expac", "-S", "%r\t%n\t%v\t%m\t%d", *chunk],
            timeout=20,
            allowed_rcs=(0, 1),
        )
        if not stdout:
            continue
        for line in stdout.splitlines():
            parts = line.split("\t", 4)
            if len(parts) < 5:
                continue
            repo, name, _ver, size_str, desc = parts
            rank = priority_index.get(repo, len(priority_index) + 100)
            size_val = int(size_str) if size_str.isdigit() else 0
            current = best_by_name.get(name)
            if current is None or rank < current[0]:
                best_by_name[name] = (rank, repo, size_val, desc)

    for update in updates:
        meta = best_by_name.get(update.name)
        if meta is not None:
            _, repo, size_val, desc = meta
            if not update.repo:
                update.repo = repo
            if not update.download_size:
                update.download_size = size_val
            if not update.description:
                update.description = desc


def _parse_pkg_list_field(value: str) -> list[str]:
    """Parse pacman `-Qi` Depends On / Required By whitespace-separated list."""
    stripped = value.strip()
    if not stripped or stripped == "None":
        return []
    result: list[str] = []
    for token in stripped.split():
        # Strip version constraints like `glibc>=2.38` or soname constraints `libfoo.so=1-64`
        base = re.split(r"[<>=:]", token, maxsplit=1)[0]
        if base and base not in result:
            result.append(base)
    return result


def parse_pacman_qi(text: str, foreign_names: set[str] | None = None) -> dict[str, InstalledPackage]:
    """Parse `pacman -Qi` text output into a dict keyed by package name."""
    installed: dict[str, InstalledPackage] = {}
    foreign = foreign_names or set()
    current: dict[str, str] = {}
    last_key: str | None = None

    def flush_record() -> None:
        name = current.get("Name", "").strip()
        if not name:
            return
        installed[name] = InstalledPackage(
            name=name,
            version=current.get("Version", "").strip(),
            depends_on=_parse_pkg_list_field(current.get("Depends On", "")),
            required_by=_parse_pkg_list_field(current.get("Required By", "")),
            is_foreign=name in foreign,
            description=current.get("Description", "").strip(),
        )

    for line in text.splitlines():
        if not line.strip():
            flush_record()
            current = {}
            last_key = None
            continue
        if ":" in line and not line[0].isspace():
            key, val = line.split(":", 1)
            key_clean = key.strip()
            current[key_clean] = val.strip()
            last_key = key_clean
        elif last_key is not None and line[0].isspace():
            current[last_key] = f"{current.get(last_key, '')} {line.strip()}".strip()

    flush_record()
    return installed


def load_installed_packages() -> dict[str, InstalledPackage]:
    """Load installed package metadata and foreign package flags from pacman."""
    if not shutil.which("pacman"):
        return {}

    foreign_names: set[str] = set()
    rc_qm, stdout_qm, _ = _run_cmd(["pacman", "-Qmq"], timeout=15, allowed_rcs=(0, 1))
    if rc_qm in (0, 1) and stdout_qm:
        foreign_names = {line.strip() for line in stdout_qm.splitlines() if line.strip()}

    rc_qi, stdout_qi, _ = _run_cmd(["pacman", "-Qi"], timeout=30)
    if rc_qi != 0 or not stdout_qi:
        return {}

    return parse_pacman_qi(stdout_qi, foreign_names=foreign_names)
