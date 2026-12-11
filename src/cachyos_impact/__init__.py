"""CachyOS Update Impact Analyzer package."""

from __future__ import annotations

from .analyzer import analyze_updates
from .models import ImpactReport, PackageUpdate, RiskLevel, SystemPosture

__all__ = [
    "__version__",
    "ImpactReport",
    "PackageUpdate",
    "RiskLevel",
    "SystemPosture",
    "analyze_updates",
]

__version__ = "0.1.0"
