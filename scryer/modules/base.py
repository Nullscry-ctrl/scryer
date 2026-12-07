"""Module base class, shared scan context and registry."""
from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, ClassVar

from scryer.config import ScanConfig
from scryer.models import HostResult
from scryer.ratelimit import RateLimiter
from scryer.scope import Scope

REGISTRY: dict[str, type["Module"]] = {}


def register(cls: type["Module"]) -> type["Module"]:
    if not cls.name:
        raise ValueError(f"{cls.__name__} must define a name")
    REGISTRY[cls.name] = cls
    return cls


@dataclass
class ScanContext:
    config: ScanConfig
    scope: Scope
    limiter: RateLimiter
    log: Any                                  # scryer.ui.Logger
    shared: dict[str, Any] = field(default_factory=dict)  # cross-module scratch space


class Module(ABC):
    name: ClassVar[str] = ""
    description: ClassVar[str] = ""
    requires_alive: ClassVar[bool] = True     # skip for hosts discovery marked down

    def __init__(self, ctx: ScanContext):
        self.ctx = ctx

    @abstractmethod
    async def run(self, host: HostResult) -> None:
        """Enrich `host` in place. Raise freely: the engine isolates failures per host."""


async def tcp_connect(ip: str, port: int, timeout: float, ssl=None, server_hostname=None):
    """Open a TCP connection. Returns (state, reader, writer).

    state: 'open' | 'closed' (RST) | 'filtered' (timeout) | 'unreachable'.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port, ssl=ssl, server_hostname=server_hostname if ssl else None),
            timeout,
        )
        return "open", reader, writer
    except ConnectionRefusedError:
        return "closed", None, None
    except (asyncio.TimeoutError, TimeoutError):
        return "filtered", None, None
    except OSError:
        return "unreachable", None, None


async def close_writer(writer) -> None:
    if writer is None:
        return
    try:
        writer.close()
        await asyncio.wait_for(writer.wait_closed(), 1.0)
    except Exception:
        pass
