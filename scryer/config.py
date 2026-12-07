"""YAML configuration loading with validated defaults."""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465,
    587, 631, 636, 993, 995, 1433, 1521, 2049, 2375, 3000, 3306, 3389, 5000, 5432,
    5601, 5900, 5984, 5985, 6379, 8000, 8008, 8080, 8090, 8443, 8888, 9000, 9200, 10000,
    11211, 27017,
]
DISCOVERY_PORTS = [80, 443, 22, 445, 3389, 135, 139, 21, 25, 8080]


class ConfigError(Exception):
    pass


def parse_ports(spec) -> list[int]:
    """Accept 'top', a list, or a string like '22,80,8000-8100'."""
    if spec in (None, "top"):
        return list(TOP_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    items = spec if isinstance(spec, list) else str(spec).split(",")
    ports: set[int] = set()
    for item in items:
        s = str(item).strip()
        if not s:
            continue
        if "-" in s:
            a, b = (int(x) for x in s.split("-", 1))
            ports.update(range(a, b + 1))
        else:
            ports.add(int(s))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ConfigError(f"Invalid port(s): {bad[:5]}")
    return sorted(ports)


@dataclass
class ScanConfig:
    targets: list[str]
    scope_file: str
    ports: list[int] = field(default_factory=lambda: list(TOP_PORTS))
    rate_limit: float = 200.0          # max new connections per second (global)
    threads: int = 100                 # max concurrent connections
    timeout: float = 1.5               # per-connection timeout, seconds
    retries: int = 0
    host_discovery: bool = True
    discovery_ports: list[int] = field(default_factory=lambda: list(DISCOVERY_PORTS))
    service_detection: bool = True
    output_dir: str = "reports"
    report_formats: list[str] = field(default_factory=lambda: ["json", "html"])
    web: dict = field(default_factory=dict)  # web module options (user_agent, max_body_kb, max_redirects)
    content: dict = field(default_factory=dict)  # content module options (wordlist, status_codes, max_paths)
    cve: dict = field(default_factory=dict)  # cve module options (database, min_cvss, flag_backported)
    modules: list[str] = field(default_factory=lambda: ["discovery", "portscan", "services", "web", "tls", "content", "cve", "findings"])

    @classmethod
    def load(cls, path: str | Path) -> "ScanConfig":
        p = Path(path)
        if not p.is_file():
            raise ConfigError(f"Config file not found: {p}")
        try:
            raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as e:
            raise ConfigError(f"Invalid YAML in {p}: {e}") from e
        return cls.from_dict(raw, base=p.parent)

    @classmethod
    def from_dict(cls, raw: dict, base: Path = Path(".")) -> "ScanConfig":
        targets = raw.get("targets") or []
        if isinstance(targets, str):
            targets = [targets]
        scope = raw.get("scope_file")
        if not scope:
            raise ConfigError("Config must define 'scope_file' (authorized scope is mandatory).")
        scope_path = Path(scope)
        if not scope_path.is_absolute() and not scope_path.exists():
            scope_path = base / scope_path
        scan = raw.get("scan", {}) or {}
        cfg = cls(
            targets=[str(t).strip() for t in targets if str(t).strip()],
            scope_file=str(scope_path),
            ports=parse_ports(scan.get("ports", "top")),
            rate_limit=float(scan.get("rate_limit", 200)),
            threads=int(scan.get("threads", 100)),
            timeout=float(scan.get("timeout", 1.5)),
            retries=int(scan.get("retries", 0)),
            host_discovery=bool(scan.get("host_discovery", True)),
            discovery_ports=parse_ports(scan.get("discovery_ports", DISCOVERY_PORTS)),
            service_detection=bool(scan.get("service_detection", True)),
            output_dir=str((raw.get("output", {}) or {}).get("dir", "reports")),
            report_formats=list((raw.get("output", {}) or {}).get("formats", ["json", "html"])),
            web=dict(raw.get("web") or {}),
            content=dict(raw.get("content") or {}),
            cve=dict(raw.get("cve") or {}),
            modules=list(raw.get("modules", ["discovery", "portscan", "services", "web", "tls", "content", "cve", "findings"])),
        )
        if cfg.rate_limit <= 0 or cfg.threads <= 0 or cfg.timeout <= 0:
            raise ConfigError("rate_limit, threads and timeout must be positive.")
        return cfg
