"""Host discovery: TCP 'ping' on common ports, with ICMP (system ping) fallback.

Unprivileged by design. A TCP RST (connection refused) still proves the host is up.
"""
from __future__ import annotations

import asyncio
import subprocess

from scryer.compat import IS_WINDOWS, ping_command
from scryer.models import HostResult
from scryer.modules.base import Module, close_writer, register, tcp_connect


@register
class HostDiscovery(Module):
    name = "discovery"
    description = "Determine whether hosts are alive (TCP probe + ICMP fallback)"
    requires_alive = False

    async def run(self, host: HostResult) -> None:
        cfg = self.ctx.config
        if not cfg.host_discovery:
            host.alive, host.discovery_method = True, "skipped (assumed up)"
            return

        async def probe(port: int):
            async with self.ctx.limiter.slot():
                state, _, w = await tcp_connect(host.ip, port, cfg.timeout)
                await close_writer(w)
            if state in ("open", "closed"):
                return f"tcp/{port} ({'syn-ack' if state == 'open' else 'rst'})"
            return None

        tasks = [asyncio.create_task(probe(p)) for p in cfg.discovery_ports]
        try:
            for fut in asyncio.as_completed(tasks):
                method = await fut
                if method:
                    host.alive, host.discovery_method = True, method
                    return
        finally:
            for t in tasks:
                t.cancel()

        if await self._icmp(host.ip):
            host.alive, host.discovery_method = True, "icmp echo"

    async def _icmp(self, ip: str) -> bool:
        cmd = ping_command(ip)
        if not cmd:
            return False

        def _run() -> bool:
            kw = {"creationflags": subprocess.CREATE_NO_WINDOW} if IS_WINDOWS else {}
            try:
                return subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                      timeout=4, check=False, **kw).returncode == 0
            except (OSError, subprocess.SubprocessError):
                return False

        async with self.ctx.limiter.slot():
            return await asyncio.to_thread(_run)
