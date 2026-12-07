"""Shared fixtures. Every network primitive is mocked: tests are offline and fast."""
from __future__ import annotations

import asyncio.proactor_events
import socket
import textwrap

import pytest

from scryer.config import ScanConfig
from scryer.modules.base import ScanContext
from scryer.ratelimit import RateLimiter
from scryer.scope import Scope


class NullLog:
    def __getattr__(self, _):
        return lambda *a, **k: None


SCOPE_YAML = """
authorization:
  engagement: Test engagement
  client: Test client
  authorized_by: Tester
  valid_from: 2000-01-01
  valid_until: 2999-12-31
in_scope:
  domains: [example.com, "*.example.com"]
  ips: [192.0.2.0/24, 198.51.100.10]
exclude:
  domains: [prod-db.example.com]
  ips: [192.0.2.1]
"""


@pytest.fixture
def scope_file(tmp_path):
    p = tmp_path / "scope.yaml"
    p.write_text(textwrap.dedent(SCOPE_YAML), encoding="utf-8")
    return p


@pytest.fixture
def scope(scope_file):
    return Scope.load(scope_file)


@pytest.fixture(autouse=True)
def no_real_network(monkeypatch):
    """Fail loudly if any test reaches for the real network or DNS."""
    def blocked(*a, **k):
        raise AssertionError(f"real network access attempted: {a[:2]}")
    real_connect, real_socketpair = socket.socket.connect, socket.socketpair

    def socketpair(*a, **k):
        # Windows has no native socketpair(): Python emulates it with a loopback connect() to its
        # own listener, and asyncio calls it to create every event loop. Allow only that connect.
        with pytest.MonkeyPatch.context() as m:
            m.setattr(socket.socket, "connect", real_connect)
            return real_socketpair(*a, **k)
    monkeypatch.setattr(socket, "create_connection", blocked)
    monkeypatch.setattr(socket.socket, "connect", blocked)
    monkeypatch.setattr(socket, "socketpair", socketpair)
    # asyncio.run()'s default loop on Windows (Proactor) connects via ConnectEx, not socket.connect().
    monkeypatch.setattr(asyncio.proactor_events.BaseProactorEventLoop, "sock_connect",
                        lambda loop, sock, address: blocked(sock, address))

    fake_dns = {"example.com": "192.0.2.10", "www.example.com": "192.0.2.11",
                "prod-db.example.com": "192.0.2.12", "evil.org": "203.0.113.5",
                "excluded-ip.example.com": "192.0.2.1"}

    def getaddrinfo(host, *a, **k):
        if host not in fake_dns:
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (fake_dns[host], 0))]
    monkeypatch.setattr(socket, "getaddrinfo", getaddrinfo)


@pytest.fixture
def make_ctx(scope, scope_file):
    def _make(**cfg):
        config = ScanConfig(targets=["192.0.2.10"], scope_file=str(scope_file), timeout=0.2, **cfg)
        return ScanContext(config, scope, RateLimiter(100000, 1000), NullLog())
    return _make
