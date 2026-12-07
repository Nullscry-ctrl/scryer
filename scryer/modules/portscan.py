"""Async TCP connect port scanner (rate limited, concurrency capped)."""
from __future__ import annotations

import asyncio

from scryer.models import HostResult, Service
from scryer.modules.base import Module, close_writer, register, tcp_connect

# Default service names by port (refined later by service detection).
PORT_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 81: "http",
    88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "smtp",
    631: "ipp", 636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle",
    2049: "nfs", 2375: "docker", 3000: "http", 3306: "mysql", 3389: "rdp", 5000: "http",
    5432: "postgresql", 5601: "http", 5900: "vnc", 5984: "http", 5985: "winrm", 6379: "redis",
    8000: "http", 8008: "http", 8080: "http-proxy", 8090: "http", 8443: "https", 8888: "http",
    9000: "http", 9200: "elasticsearch", 10000: "http", 11211: "memcached", 27017: "mongodb",
}


@register
class PortScan(Module):
    name = "portscan"
    description = "TCP connect scan of configured ports"

    async def run(self, host: HostResult) -> None:
        cfg = self.ctx.config

        async def scan(port: int) -> int | None:
            for _ in range(cfg.retries + 1):
                async with self.ctx.limiter.slot():
                    state, _, w = await tcp_connect(host.ip, port, cfg.timeout)
                    await close_writer(w)
                if state == "open":
                    return port
                if state == "closed":
                    return None
            return None

        results = await asyncio.gather(*(scan(p) for p in cfg.ports), return_exceptions=True)
        for r in results:
            if isinstance(r, Exception):
                host.errors.append(f"portscan: {type(r).__name__}: {r}")
            elif r is not None:
                host.services.append(Service(port=r, name=PORT_NAMES.get(r, "unknown")))
                self.ctx.log.found(f"{host.ip}:{r}/tcp open ({PORT_NAMES.get(r, 'unknown')})")
        host.services.sort(key=lambda s: s.port)
