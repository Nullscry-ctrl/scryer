"""Scan orchestration: runs the configured module pipeline over every in-scope host."""
from __future__ import annotations

import asyncio
import time
from datetime import datetime, timezone

from rich.progress import BarColumn, MofNCompleteColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from scryer.config import ScanConfig
from scryer.models import HostResult
from scryer.modules import REGISTRY, ScanContext
from scryer.modules.findings import consolidate
from scryer.ratelimit import RateLimiter
from scryer.scope import ResolvedTarget, Scope

HOST_PARALLELISM = 16  # hosts processed concurrently (connections still bounded by limiter)


class Engine:
    def __init__(self, config: ScanConfig, scope: Scope, log, console):
        self.config, self.scope, self.log, self.console = config, scope, log, console
        unknown = [m for m in config.modules if m not in REGISTRY]
        if unknown:
            raise ValueError(f"Unknown module(s): {unknown}. Available: {sorted(REGISTRY)}")
        self.ctx = ScanContext(config, scope, RateLimiter(config.rate_limit, config.threads), log)
        self.modules = [REGISTRY[m](self.ctx) for m in config.modules]

    async def _scan_host(self, rt: ResolvedTarget) -> HostResult:
        host = HostResult(target=rt.target, ip=rt.ip, hostnames=[rt.hostname] if rt.hostname else [])
        # Defense in depth: re-verify scope right before touching the host.
        if not self.scope.ip_allowed(rt.ip) and not (rt.hostname and self.scope.domain_allowed(rt.hostname)):
            host.errors.append("refused: out of scope")
            return host
        for mod in self.modules:
            if mod.requires_alive and not host.alive:
                break
            try:
                await mod.run(host)
            except asyncio.CancelledError:
                raise
            except Exception as e:  # isolate: one module/host failure never kills the scan
                host.errors.append(f"{mod.name}: {type(e).__name__}: {e}")
                self.log.debug(f"{rt.ip} {mod.name} failed: {e!r}")
        try:
            consolidate(host)
        except Exception as e:
            host.errors.append(f"consolidate: {e!r}")
        host.findings.sort(key=lambda f: (-f.severity.rank, f.port or 0))
        return host

    async def run(self, targets: list[ResolvedTarget]) -> dict:
        started = datetime.now(timezone.utc)
        t0 = time.monotonic()
        sem = asyncio.Semaphore(HOST_PARALLELISM)
        results: list[HostResult] = []

        with Progress(SpinnerColumn(), TextColumn("[bold]{task.description}"), BarColumn(),
                      MofNCompleteColumn(), TimeElapsedColumn(), console=self.console, transient=True) as prog:
            task = prog.add_task("Scanning hosts", total=len(targets))

            async def worker(rt):
                async with sem:
                    try:
                        res = await self._scan_host(rt)
                    except Exception as e:
                        res = HostResult(target=rt.target, ip=rt.ip, errors=[f"fatal: {e!r}"])
                    results.append(res)
                    prog.advance(task)

            await asyncio.gather(*(worker(rt) for rt in targets))

        order = {rt.ip: i for i, rt in enumerate(targets)}
        results.sort(key=lambda h: order.get(h.ip, 0))
        return {
            "started": started.isoformat(timespec="seconds"),
            "finished": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "duration_s": round(time.monotonic() - t0, 2),
            "hosts": results,
        }
