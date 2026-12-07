"""Core data models shared by every module and reporter."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["info", "low", "medium", "high", "critical"].index(self.value)


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    name: str = "unknown"
    product: str | None = None
    version: str | None = None
    banner: str | None = None
    tls: bool = False
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class Finding:
    title: str
    severity: Severity
    description: str
    remediation: str
    module: str
    port: int | None = None
    evidence: str | None = None
    exploited: bool = False          # a matched CVE is in CISA's known-exploited catalogue


def finding_order(f: Finding) -> tuple:
    """Exploited-in-the-wild issues first, then by severity, then by port."""
    return (not f.exploited, -f.severity.rank, f.port or 0)


@dataclass
class Technology:
    """A detected product (server, framework, CMS, library). Input for CVE matching."""
    name: str
    version: str | None = None
    category: str = "other"          # server | language | framework | cms | js-library | cdn | other
    port: int | None = None
    source: str | None = None        # e.g. "header:Server", "html:meta-generator"


@dataclass
class HostResult:
    target: str                 # as given by the user (hostname or IP)
    ip: str
    hostnames: list[str] = field(default_factory=list)
    alive: bool = False
    discovery_method: str | None = None
    services: list[Service] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    technologies: list[Technology] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)  # room for Phase 2+ module data

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        for f in d["findings"]:
            f["severity"] = f["severity"].value if isinstance(f["severity"], Severity) else f["severity"]
        return d
