"""Scope enforcement: nothing is touched unless it is explicitly authorized."""
from __future__ import annotations

import fnmatch
import ipaddress
import json
import socket
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

import yaml

MAX_EXPANSION = 65536  # refuse absurdly large CIDR expansions


class ScopeError(Exception):
    pass


@dataclass
class ResolvedTarget:
    target: str
    ip: str
    hostname: str | None = None


@dataclass
class Scope:
    engagement: str
    client: str
    authorized_by: str
    reference: str | None
    valid_from: date | None
    valid_until: date | None
    domains: list[str] = field(default_factory=list)
    networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    exclude_domains: list[str] = field(default_factory=list)
    exclude_networks: list[ipaddress._BaseNetwork] = field(default_factory=list)
    source: str = ""

    # ---------- loading ----------
    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        p = Path(path)
        if not p.is_file():
            raise ScopeError(f"Scope file not found: {p}. A scope file is mandatory.")
        try:
            raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as e:
            raise ScopeError(f"Invalid scope YAML: {e}") from e

        auth = raw.get("authorization") or {}
        for key in ("engagement", "client", "authorized_by"):
            if not auth.get(key):
                raise ScopeError(f"Scope file missing authorization.{key}")

        def nets(items):
            out = []
            for i in items or []:
                try:
                    out.append(ipaddress.ip_network(str(i), strict=False))
                except ValueError as e:
                    raise ScopeError(f"Invalid IP/CIDR in scope: {i}") from e
            return out

        inc = raw.get("in_scope") or {}
        exc = raw.get("exclude") or {}
        scope = cls(
            engagement=str(auth["engagement"]),
            client=str(auth["client"]),
            authorized_by=str(auth["authorized_by"]),
            reference=auth.get("reference"),
            valid_from=_as_date(auth.get("valid_from")),
            valid_until=_as_date(auth.get("valid_until")),
            domains=[d.lower().strip() for d in inc.get("domains") or []],
            networks=nets(inc.get("ips")),
            exclude_domains=[d.lower().strip() for d in exc.get("domains") or []],
            exclude_networks=nets(exc.get("ips")),
            source=str(p.resolve()),
        )
        if not scope.domains and not scope.networks:
            raise ScopeError("Scope file authorizes nothing (in_scope.domains / in_scope.ips are empty).")
        return scope

    # ---------- checks ----------
    def check_window(self, today: date | None = None) -> None:
        today = today or date.today()
        if self.valid_from and today < self.valid_from:
            raise ScopeError(f"Authorization not yet valid (starts {self.valid_from}).")
        if self.valid_until and today > self.valid_until:
            raise ScopeError(f"Authorization expired on {self.valid_until}.")

    def domain_allowed(self, host: str) -> bool:
        h = host.lower().rstrip(".")
        if any(_dmatch(h, d) for d in self.exclude_domains):
            return False
        return any(_dmatch(h, d) for d in self.domains)

    def ip_allowed(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        if any(addr in n for n in self.exclude_networks):
            return False
        return any(addr in n for n in self.networks)

    # ---------- target resolution ----------
    def resolve_targets(self, targets: list[str]) -> tuple[list[ResolvedTarget], list[tuple[str, str]]]:
        """Return (allowed, refused[(target, reason)]). Never raises for a single bad target."""
        allowed: list[ResolvedTarget] = []
        refused: list[tuple[str, str]] = []
        seen: set[str] = set()

        def add(rt: ResolvedTarget):
            if rt.ip not in seen:
                seen.add(rt.ip)
                allowed.append(rt)
            elif rt.hostname:  # same IP reached via a hostname: keep the name for SNI/Host headers
                prev = next(a for a in allowed if a.ip == rt.ip)
                prev.hostname = prev.hostname or rt.hostname

        for t in targets:
            try:
                if _is_ip_or_cidr(t):
                    net = ipaddress.ip_network(t, strict=False)
                    if net.num_addresses > MAX_EXPANSION:
                        refused.append((t, f"range too large (> {MAX_EXPANSION} addresses)"))
                        continue
                    hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
                    for ip in hosts:
                        if self.ip_allowed(str(ip)):
                            add(ResolvedTarget(t, str(ip)))
                        else:
                            excluded = any(ip in n for n in self.exclude_networks)
                            refused.append((str(ip), "IP explicitly excluded" if excluded else "IP not in authorized scope"))
                else:
                    if not self.domain_allowed(t):
                        refused.append((t, "domain not in authorized scope"))
                        continue
                    try:
                        infos = socket.getaddrinfo(t, None, proto=socket.IPPROTO_TCP)
                    except socket.gaierror as e:
                        refused.append((t, f"DNS resolution failed: {e.strerror}"))
                        continue
                    ips = sorted({i[4][0] for i in infos if i[0] == socket.AF_INET}) or \
                          sorted({i[4][0] for i in infos})
                    for ip in ips:
                        # Respect IP exclusions even for in-scope hostnames.
                        if any(ipaddress.ip_address(ip) in n for n in self.exclude_networks):
                            refused.append((f"{t} ({ip})", "resolved IP explicitly excluded"))
                        else:
                            add(ResolvedTarget(t, ip, hostname=t))
            except Exception as e:  # one bad entry must not stop the rest
                refused.append((t, f"invalid target: {e}"))
        return allowed, refused

    def summary(self) -> dict:
        return {
            "engagement": self.engagement,
            "client": self.client,
            "authorized_by": self.authorized_by,
            "reference": self.reference,
            "valid_from": str(self.valid_from) if self.valid_from else None,
            "valid_until": str(self.valid_until) if self.valid_until else None,
            "domains": self.domains,
            "ips": [str(n) for n in self.networks],
            "exclude": {"domains": self.exclude_domains, "ips": [str(n) for n in self.exclude_networks]},
            "source": self.source,
        }


def log_authorization(scope: Scope, operator: str, targets: list[str], log_dir: str | Path = "logs") -> dict:
    """Append a timestamped authorization confirmation record (JSON lines)."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": "authorization_confirmed",
        "operator": operator,
        "targets": targets,
        "scope": scope.summary(),
    }
    d = Path(log_dir)
    d.mkdir(parents=True, exist_ok=True)
    with open(d / "authorization.log", "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return record


def _as_date(v) -> date | None:
    if v is None or v == "":
        return None
    if isinstance(v, date):
        return v
    return date.fromisoformat(str(v))


def _dmatch(host: str, pattern: str) -> bool:
    """'example.com' matches itself; '*.example.com' matches subdomains only."""
    pattern = pattern.rstrip(".")
    if pattern.startswith("*."):
        return host.endswith(pattern[1:])
    if any(c in pattern for c in "*?["):
        return fnmatch.fnmatch(host, pattern)
    return host == pattern


def _is_ip_or_cidr(t: str) -> bool:
    try:
        ipaddress.ip_network(t, strict=False)
        return True
    except ValueError:
        return False
