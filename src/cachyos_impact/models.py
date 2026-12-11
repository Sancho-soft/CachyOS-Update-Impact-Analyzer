"""Data models for CachyOS Update Impact Analyzer."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class RiskLevel(str, Enum):
    """Risk severity levels with deterministic ordering."""

    LOW = "LOW"
    MODERATE = "MODERATE"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        return _RISK_RANK[self]

    @classmethod
    def from_string(cls, value: str) -> "RiskLevel":
        normalized = value.strip().upper()
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(level.value.lower() for level in cls)
            raise ValueError(f"Invalid risk level {value!r}; expected one of: {valid}") from exc

    def __ge__(self, other: object) -> bool:
        if isinstance(other, RiskLevel):
            return self.rank >= other.rank
        return NotImplemented

    def __gt__(self, other: object) -> bool:
        if isinstance(other, RiskLevel):
            return self.rank > other.rank
        return NotImplemented

    def __le__(self, other: object) -> bool:
        if isinstance(other, RiskLevel):
            return self.rank <= other.rank
        return NotImplemented

    def __lt__(self, other: object) -> bool:
        if isinstance(other, RiskLevel):
            return self.rank < other.rank
        return NotImplemented


_RISK_RANK: dict[RiskLevel, int] = {
    RiskLevel.LOW: 0,
    RiskLevel.MODERATE: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}


@dataclass(slots=True)
class PackageUpdate:
    """Represents a single pending package upgrade, rebuild, or downgrade."""

    name: str
    old_version: str
    new_version: str
    repo: str = ""
    source: str = "pacman"
    download_size: int = 0
    installed_size_delta: int = 0
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PackageUpdate":
        return cls(
            name=str(data.get("name", "")),
            old_version=str(data.get("old_version", "")),
            new_version=str(data.get("new_version", "")),
            repo=str(data.get("repo", "")),
            source=str(data.get("source", "pacman")),
            download_size=int(data.get("download_size", 0) or 0),
            installed_size_delta=int(data.get("installed_size_delta", 0) or 0),
            description=str(data.get("description", "")),
        )


@dataclass(slots=True)
class InstalledPackage:
    """Local package metadata loaded from the ALPM local database."""

    name: str
    version: str
    required_by: list[str] = field(default_factory=list)
    depends_on: list[str] = field(default_factory=list)
    is_foreign: bool = False
    description: str = ""


@dataclass(slots=True)
class SystemPosture:
    """Snapshot of the host CachyOS/Arch system readiness and stack."""

    distro: str = "Unknown"
    running_kernel: str = "Unknown"
    repo_priority: list[str] = field(default_factory=list)
    cachyos_tier: str = "unknown"
    installed_kernels: list[str] = field(default_factory=list)
    bootloader: str = "unknown"
    initramfs: str = "unknown"
    root_fs: str = "unknown"
    has_snapper: bool = False
    has_snap_pac: bool = False
    has_grub_btrfs: bool = False
    has_limine_snapper: bool = False
    has_timeshift: bool = False
    dkms_packages: list[str] = field(default_factory=list)
    pacnew_count: int = 0
    pacnew_files: list[str] = field(default_factory=list)

    @property
    def has_automatic_snapshots(self) -> bool:
        return (self.has_snapper and self.has_snap_pac) or self.has_timeshift

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["has_automatic_snapshots"] = self.has_automatic_snapshots
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "SystemPosture":
        pacnew_files = [str(p) for p in data.get("pacnew_files", [])]
        pacnew_count = int(data.get("pacnew_count", len(pacnew_files)) or 0)
        return cls(
            distro=str(data.get("distro", "Unknown")),
            running_kernel=str(data.get("running_kernel", "Unknown")),
            repo_priority=[str(r) for r in data.get("repo_priority", [])],
            cachyos_tier=str(data.get("cachyos_tier", "unknown")),
            installed_kernels=[str(k) for k in data.get("installed_kernels", [])],
            bootloader=str(data.get("bootloader", "unknown")),
            initramfs=str(data.get("initramfs", "unknown")),
            root_fs=str(data.get("root_fs", "unknown")),
            has_snapper=bool(data.get("has_snapper", False)),
            has_snap_pac=bool(data.get("has_snap_pac", False)),
            has_grub_btrfs=bool(data.get("has_grub_btrfs", False)),
            has_limine_snapper=bool(data.get("has_limine_snapper", False)),
            has_timeshift=bool(data.get("has_timeshift", False)),
            dkms_packages=[str(d) for d in data.get("dkms_packages", [])],
            pacnew_count=pacnew_count,
            pacnew_files=pacnew_files,
        )


@dataclass(slots=True)
class HookMatch:
    """ALPM hook expected to fire during the update transaction."""

    name: str
    path: str
    when: str
    description: str
    matched_packages: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "HookMatch":
        return cls(
            name=str(data.get("name", "")),
            path=str(data.get("path", "")),
            when=str(data.get("when", "")),
            description=str(data.get("description", "")),
            matched_packages=[str(p) for p in data.get("matched_packages", [])],
        )


@dataclass(slots=True)
class NewsAlert:
    """Arch/CachyOS news entry matched against pending updates."""

    source: str
    title: str
    published: str
    link: str
    matched_packages: list[str] = field(default_factory=list)
    manual_intervention: bool = False
    summary: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "NewsAlert":
        return cls(
            source=str(data.get("source", "Arch Linux News")),
            title=str(data.get("title", "")),
            published=str(data.get("published", "")),
            link=str(data.get("link", "")),
            matched_packages=[str(p) for p in data.get("matched_packages", [])],
            manual_intervention=bool(data.get("manual_intervention", False)),
            summary=str(data.get("summary", "")),
        )


@dataclass(slots=True)
class CoherenceAlert:
    """Cross-package or system-posture hazard identified by the analyzer."""

    code: str
    severity: RiskLevel
    title: str
    details: str
    affected_packages: list[str] = field(default_factory=list)
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "CoherenceAlert":
        return cls(
            code=str(data.get("code", "")),
            severity=RiskLevel.from_string(str(data.get("severity", "LOW"))),
            title=str(data.get("title", "")),
            details=str(data.get("details", "")),
            affected_packages=[str(p) for p in data.get("affected_packages", [])],
            remediation=str(data.get("remediation", "")),
        )


@dataclass(slots=True)
class PackageImpact:
    """Detailed risk assessment for an individual pending package update."""

    update: PackageUpdate
    change_type: str
    risk_level: RiskLevel
    risk_score: int
    categories: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    reverse_dep_count: int = 0
    reboot_required: bool = False
    session_restart: bool = False
    services_to_restart: list[str] = field(default_factory=list)
    aur_dependents: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "update": self.update.to_dict(),
            "change_type": self.change_type,
            "risk_level": self.risk_level.value,
            "risk_score": self.risk_score,
            "categories": list(self.categories),
            "reasons": list(self.reasons),
            "reverse_dep_count": self.reverse_dep_count,
            "reboot_required": self.reboot_required,
            "session_restart": self.session_restart,
            "services_to_restart": list(self.services_to_restart),
            "aur_dependents": list(self.aur_dependents),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PackageImpact":
        return cls(
            update=PackageUpdate.from_dict(data.get("update", {})),
            change_type=str(data.get("change_type", "unknown")),
            risk_level=RiskLevel.from_string(str(data.get("risk_level", "LOW"))),
            risk_score=int(data.get("risk_score", 0) or 0),
            categories=[str(c) for c in data.get("categories", [])],
            reasons=[str(r) for r in data.get("reasons", [])],
            reverse_dep_count=int(data.get("reverse_dep_count", 0) or 0),
            reboot_required=bool(data.get("reboot_required", False)),
            session_restart=bool(data.get("session_restart", False)),
            services_to_restart=[str(s) for s in data.get("services_to_restart", [])],
            aur_dependents=[str(a) for a in data.get("aur_dependents", [])],
        )


@dataclass(slots=True)
class ImpactReport:
    """Complete pre-flight impact analysis output."""

    generated_at: str
    data_source: str
    system_posture: SystemPosture
    overall_risk_level: RiskLevel
    overall_risk_score: int
    score_breakdown: dict[str, int]
    total_packages: int
    counts_by_level: dict[str, int]
    counts_by_category: dict[str, int]
    package_impacts: list[PackageImpact] = field(default_factory=list)
    coherence_alerts: list[CoherenceAlert] = field(default_factory=list)
    hook_matches: list[HookMatch] = field(default_factory=list)
    news_alerts: list[NewsAlert] = field(default_factory=list)
    reboot_required: bool = False
    session_restart_recommended: bool = False
    services_to_restart: list[str] = field(default_factory=list)
    aur_rebuild_candidates: list[str] = field(default_factory=list)
    pre_update_checklist: list[str] = field(default_factory=list)
    recommended_commands: list[str] = field(default_factory=list)
    post_update_checklist: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "generated_at": self.generated_at,
            "data_source": self.data_source,
            "system_posture": self.system_posture.to_dict(),
            "overall_risk_level": self.overall_risk_level.value,
            "overall_risk_score": self.overall_risk_score,
            "score_breakdown": dict(self.score_breakdown),
            "total_packages": self.total_packages,
            "counts_by_level": dict(self.counts_by_level),
            "counts_by_category": dict(self.counts_by_category),
            "package_impacts": [item.to_dict() for item in self.package_impacts],
            "coherence_alerts": [item.to_dict() for item in self.coherence_alerts],
            "hook_matches": [item.to_dict() for item in self.hook_matches],
            "news_alerts": [item.to_dict() for item in self.news_alerts],
            "reboot_required": self.reboot_required,
            "session_restart_recommended": self.session_restart_recommended,
            "services_to_restart": list(self.services_to_restart),
            "aur_rebuild_candidates": list(self.aur_rebuild_candidates),
            "pre_update_checklist": list(self.pre_update_checklist),
            "recommended_commands": list(self.recommended_commands),
            "post_update_checklist": list(self.post_update_checklist),
            "warnings": list(self.warnings),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ImpactReport":
        return cls(
            generated_at=str(data.get("generated_at", "")),
            data_source=str(data.get("data_source", "")),
            system_posture=SystemPosture.from_dict(data.get("system_posture", {})),
            overall_risk_level=RiskLevel.from_string(str(data.get("overall_risk_level", "LOW"))),
            overall_risk_score=int(data.get("overall_risk_score", 0) or 0),
            score_breakdown={str(k): int(v) for k, v in data.get("score_breakdown", {}).items()},
            total_packages=int(data.get("total_packages", 0) or 0),
            counts_by_level={str(k): int(v) for k, v in data.get("counts_by_level", {}).items()},
            counts_by_category={str(k): int(v) for k, v in data.get("counts_by_category", {}).items()},
            package_impacts=[PackageImpact.from_dict(item) for item in data.get("package_impacts", [])],
            coherence_alerts=[CoherenceAlert.from_dict(item) for item in data.get("coherence_alerts", [])],
            hook_matches=[HookMatch.from_dict(item) for item in data.get("hook_matches", [])],
            news_alerts=[NewsAlert.from_dict(item) for item in data.get("news_alerts", [])],
            reboot_required=bool(data.get("reboot_required", False)),
            session_restart_recommended=bool(data.get("session_restart_recommended", False)),
            services_to_restart=[str(s) for s in data.get("services_to_restart", [])],
            aur_rebuild_candidates=[str(a) for a in data.get("aur_rebuild_candidates", [])],
            pre_update_checklist=[str(x) for x in data.get("pre_update_checklist", [])],
            recommended_commands=[str(x) for x in data.get("recommended_commands", [])],
            post_update_checklist=[str(x) for x in data.get("post_update_checklist", [])],
            warnings=[str(x) for x in data.get("warnings", [])],
        )
