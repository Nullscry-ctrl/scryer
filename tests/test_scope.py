"""Scope enforcement: allowed targets pass, everything else is refused - at every layer."""
from __future__ import annotations

import asyncio
from datetime import date

import pytest
from rich.console import Console

from scryer.scope import ResolvedTarget, Scope, ScopeError


def test_in_scope_targets_allowed(scope):
    allowed, refused = scope.resolve_targets(["192.0.2.10", "198.51.100.10", "example.com", "www.example.com"])
    assert [(t.target, t.ip) for t in allowed] == [("192.0.2.10", "192.0.2.10"), ("198.51.100.10", "198.51.100.10"),
                                                   ("www.example.com", "192.0.2.11")]
    # example.com resolves to an IP already listed: deduplicated but keeps the hostname for SNI/Host
    assert allowed[0].hostname == "example.com"
    assert refused == []


@pytest.mark.parametrize("target,reason", [
    ("8.8.8.8", "IP not in authorized scope"),
    ("192.0.2.1", "IP explicitly excluded"),
    ("evil.org", "domain not in authorized scope"),
    ("prod-db.example.com", "domain not in authorized scope"),       # excluded domain
    ("example.com.evil.org", "domain not in authorized scope"),
    ("notexample.com", "domain not in authorized scope"),
    ("10.0.0.0/8", "range too large"),
    ("nosuch.example.com", "DNS resolution failed"),
])
def test_out_of_scope_refused(scope, target, reason):
    allowed, refused = scope.resolve_targets([target])
    assert allowed == []
    assert len(refused) == 1 and reason in refused[0][1]


def test_in_scope_hostname_resolving_to_excluded_ip_is_refused(scope):
    allowed, refused = scope.resolve_targets(["excluded-ip.example.com"])
    assert allowed == [] and "explicitly excluded" in refused[0][1]


def test_cidr_partially_in_scope(scope):
    allowed, refused = scope.resolve_targets(["192.0.2.0/30"])  # .1 excluded, .2 allowed
    assert [t.ip for t in allowed] == ["192.0.2.2"]
    assert [r[0] for r in refused] == ["192.0.2.1"]


def test_wildcard_only_matches_subdomains(scope):
    assert scope.domain_allowed("a.b.example.com")
    assert not scope.domain_allowed("evil-example.com")


def test_authorization_window(scope):
    scope.check_window(date(2026, 1, 1))
    scope.valid_until = date(2020, 1, 1)
    with pytest.raises(ScopeError, match="expired"):
        scope.check_window(date(2026, 1, 1))


@pytest.mark.parametrize("yaml_text,msg", [
    ("in_scope: {ips: [10.0.0.1]}", "authorization.engagement"),
    ("authorization: {engagement: e, client: c, authorized_by: a}\nin_scope: {}", "authorizes nothing"),
    ("authorization: {engagement: e, client: c, authorized_by: a}\nin_scope: {ips: [not-an-ip]}", "Invalid IP"),
])
def test_invalid_scope_files(tmp_path, yaml_text, msg):
    p = tmp_path / "s.yaml"
    p.write_text(yaml_text, encoding="utf-8")
    with pytest.raises(ScopeError, match=msg):
        Scope.load(p)


def test_missing_scope_file(tmp_path):
    with pytest.raises(ScopeError, match="mandatory"):
        Scope.load(tmp_path / "nope.yaml")


def test_engine_rechecks_scope_before_touching_host(make_ctx, scope, monkeypatch):
    """Defense in depth: even a target that bypassed resolve_targets is never contacted."""
    from scryer import engine as eng
    from scryer.modules import discovery, portscan

    async def boom(*a, **k):
        raise AssertionError("out-of-scope host was contacted")
    monkeypatch.setattr(discovery, "tcp_connect", boom)
    monkeypatch.setattr(portscan, "tcp_connect", boom)
    ctx = make_ctx(modules=["discovery", "portscan"])
    engine = eng.Engine(ctx.config, scope, ctx.log, Console(quiet=True))
    host = asyncio.run(engine._scan_host(ResolvedTarget("8.8.8.8", "8.8.8.8")))
    assert host.errors == ["refused: out of scope"] and not host.alive


def test_cli_refuses_out_of_scope_without_scanning(tmp_path, scope_file, monkeypatch):
    from scryer.cli import EXIT_SCOPE, main
    from scryer.modules import base
    monkeypatch.setattr(base, "tcp_connect", lambda *a, **k: (_ for _ in ()).throw(AssertionError("contacted")))
    cfg = tmp_path / "config.yaml"
    cfg.write_text(f"scope_file: {scope_file.as_posix()}\ntargets: [8.8.8.8, evil.org]\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    assert main(["scan", "-c", str(cfg), "--yes", "--no-color"]) == EXIT_SCOPE
    assert not (tmp_path / "logs").exists()      # no authorization record: nothing was scanned
    assert not (tmp_path / "reports").exists()
