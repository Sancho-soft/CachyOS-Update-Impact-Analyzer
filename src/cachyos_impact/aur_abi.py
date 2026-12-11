"""Foreign/AUR package ABI and stale Python site-packages scanner."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

_PY_SITE_RE = re.compile(r"/usr/lib/python(3\.\d+)/site-packages/")
_ELF_MAGIC = b"\x7fELF"


def _run_cmd(args: list[str], timeout: int = 15) -> tuple[int, str]:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def _current_python_mm() -> str:
    return f"{sys.version_info.major}.{sys.version_info.minor}"


def _is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            return fh.read(4) == _ELF_MAGIC
    except OSError:
        return False


def scan_foreign_packages(limit: int = 0) -> dict[str, Any]:
    """Inspect foreign/AUR packages for missing shared libraries or stale Python paths."""
    current_py = _current_python_mm()
    if not shutil.which("pacman"):
        return {
            "current_python": current_py,
            "packages_checked": 0,
            "issues": [],
            "warning": "`pacman` binary not found on PATH.",
        }

    rc, qm_out = _run_cmd(["pacman", "-Qmq"])
    if rc not in (0, 1):
        return {
            "current_python": current_py,
            "packages_checked": 0,
            "issues": [],
            "warning": "Failed to query foreign packages via `pacman -Qmq`.",
        }

    foreign = [line.strip() for line in qm_out.splitlines() if line.strip()]
    if limit > 0:
        foreign = foreign[:limit]

    has_ldd = bool(shutil.which("ldd"))
    issues: list[dict[str, Any]] = []

    for pkg in foreign:
        rc_ql, ql_out = _run_cmd(["pacman", "-Qlq", pkg])
        if rc_ql != 0 or not ql_out:
            continue

        stale_python_versions: set[str] = set()
        missing_libs: set[str] = set()

        for raw_path in ql_out.splitlines():
            p_str = raw_path.strip()
            if not p_str:
                continue

            py_match = _PY_SITE_RE.search(p_str)
            if py_match and py_match.group(1) != current_py:
                stale_python_versions.add(py_match.group(1))

            if has_ldd and ("/bin/" in p_str or "/lib/" in p_str) and not p_str.endswith("/"):
                path_obj = Path(p_str)
                if path_obj.is_file() and _is_elf(path_obj):
                    rc_ldd, ldd_out = _run_cmd(["ldd", p_str], timeout=10)
                    if rc_ldd == 0:
                        for ldd_line in ldd_out.splitlines():
                            if "=> not found" in ldd_line:
                                lib_name = ldd_line.strip().split("=>", 1)[0].strip()
                                missing_libs.add(lib_name)

        if stale_python_versions or missing_libs:
            issues.append(
                {
                    "package": pkg,
                    "stale_python_versions": sorted(stale_python_versions),
                    "missing_shared_libs": sorted(missing_libs),
                }
            )

    return {
        "current_python": current_py,
        "packages_checked": len(foreign),
        "issues": issues,
    }
