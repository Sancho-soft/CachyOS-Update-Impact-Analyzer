"""Local history storage for CachyOS update impact reports."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .models import ImpactReport


def default_history_dir(override: str | None = None) -> Path:
    """Resolve the history directory path."""
    if override:
        return Path(override)
    env_dir = os.environ.get("CACHYOS_IMPACT_HISTORY_DIR")
    if env_dir:
        return Path(env_dir)
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data) if xdg_data else Path.home() / ".local" / "share"
    return base / "cachyos-impact" / "history"


def save_report_history(report: ImpactReport, history_dir: str | None = None) -> Path:
    """Persist an ImpactReport JSON snapshot to the history directory."""
    target_dir = default_history_dir(history_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    safe_ts = report.generated_at.replace(":", "-")
    path = target_dir / f"report-{safe_ts}.json"
    counter = 1
    while path.exists():
        path = target_dir / f"report-{safe_ts}-{counter}.json"
        counter += 1
    path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    return path


def list_report_history(history_dir: str | None = None, limit: int = 20) -> list[dict[str, Any]]:
    """Load summary metadata from saved history files, newest first."""
    target_dir = default_history_dir(history_dir)
    if not target_dir.is_dir():
        return []

    entries: list[dict[str, Any]] = []
    files = sorted(target_dir.glob("report-*.json"), reverse=True)
    for path in files[:limit]:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        entries.append(
            {
                "file": str(path),
                "generated_at": data.get("generated_at", ""),
                "overall_risk_level": data.get("overall_risk_level", "UNKNOWN"),
                "overall_risk_score": data.get("overall_risk_score", 0),
                "total_packages": data.get("total_packages", 0),
                "data_source": data.get("data_source", ""),
            }
        )
    return entries
