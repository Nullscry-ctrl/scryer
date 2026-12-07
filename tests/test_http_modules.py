"""Web fingerprinting redirects and content discovery, against a mocked HTTP layer."""
from __future__ import annotations

import asyncio

import pytest

from scryer.models import HostResult, Service
from scryer.modules import content as content_mod
from scryer.modules import web as web_mod
from scryer.modules.content import ContentDiscovery
from scryer.modules.web import WebFingerprint


class FakeHTTP:
    """Stands in for http_get. `routes` maps path -> (status, headers, body); default 404."""

    def __init__(self, routes=None, default=(404, [], b"<html>not found</html>")):
        self.routes, self.default, self.calls = routes or {}, default, []

    async def __call__(self, ip, port, tls, host_header, path, *a, **k):
        self.calls.append((ip, port, path))
        status, headers, body = self.routes.get(path, self.default)
        return status, list(headers), body


def web_host():
    return HostResult("192.0.2.10", "192.0.2.10", alive=True, services=[Service(80, name="http")])


# ---------------------------------------------------------------- redirects (web module)
def test_off_host_redirect_is_never_followed(make_ctx, monkeypatch):
    fake = FakeHTTP({"/": (302, [("location", "https://evil.org/phish")], b"")})
    monkeypatch.setattr(web_mod, "http_get", fake)
    host = web_host()
    asyncio.run(WebFingerprint(make_ctx()).run(host))
    assert fake.calls == [("192.0.2.10", 80, "/")]                       # exactly one request, to the target
    assert host.extra["web"]["80"]["redirects"] == ["https://evil.org/phish (off-host, not followed)"]


@pytest.mark.parametrize("location", ["//evil.org/", "http://192.0.2.99/", "http://example.com.evil.org/"])
def test_tricky_off_host_redirects(make_ctx, monkeypatch, location):
    fake = FakeHTTP({"/": (301, [("location", location)], b"")})
    monkeypatch.setattr(web_mod, "http_get", fake)
    asyncio.run(WebFingerprint(make_ctx()).run(web_host()))
    assert all(ip == "192.0.2.10" for ip, _, _ in fake.calls) and len(fake.calls) == 1


def test_same_host_redirect_is_followed_and_capped(make_ctx, monkeypatch):
    fake = FakeHTTP({"/": (302, [("location", "/a")], b""), "/a": (302, [("location", "/b")], b""),
                     "/b": (302, [("location", "/c")], b""), "/c": (302, [("location", "/d")], b""),
                     "/d": (200, [], b"<title>end</title>")})
    monkeypatch.setattr(web_mod, "http_get", fake)
    host = web_host()
    asyncio.run(WebFingerprint(make_ctx(web={"max_redirects": 3})).run(host))
    assert [p for _, _, p in fake.calls] == ["/", "/a", "/b", "/c"]      # 1 + max_redirects
    assert all(ip == "192.0.2.10" for ip, _, _ in fake.calls)


def test_security_header_findings(make_ctx, monkeypatch):
    hdrs = [("server", "nginx/1.18.0"), ("x-frame-options", "DENY"), ("x-powered-by", "PHP/7.4.3")]
    monkeypatch.setattr(web_mod, "http_get", FakeHTTP({"/": (200, hdrs, b"<meta name=generator content='WordPress 5.8.1'>")}))
    host = web_host()
    asyncio.run(WebFingerprint(make_ctx()).run(host))
    sec = host.extra["web"]["80"]["security_headers"]
    assert "x-frame-options" in sec["present"]
    assert "strict-transport-security" not in sec["missing"]              # HSTS only expected on HTTPS
    assert {"content-security-policy", "x-content-type-options"} <= set(sec["missing"])
    assert {(t.name, t.version) for t in host.technologies} >= {("nginx", "1.18.0"), ("PHP", "7.4.3")}


# ---------------------------------------------------------------- content discovery
def wordlist(tmp_path, *paths):
    p = tmp_path / "words.txt"
    p.write_text("# test list\n" + "\n".join(paths) + "\n", encoding="utf-8")
    return str(p)


WORDS = ["/.git/HEAD", "/.env", "/backup/", "/admin", "/login", "/db.sql", "/config.php", "/server-status", "/old/"]


def run_content(make_ctx, tmp_path, monkeypatch, fake):
    monkeypatch.setattr(content_mod, "http_get", fake)
    host = web_host()
    asyncio.run(ContentDiscovery(make_ctx(content={"wordlist": wordlist(tmp_path, *WORDS)})).run(host))
    return host


@pytest.mark.parametrize("catch_all", [
    (200, [], b"<html><title>Welcome</title>Everything is fine</html>"),
    (403, [], b"Forbidden"),
    (302, [("location", "/login")], b""),
])
def test_catch_all_server_yields_no_findings(make_ctx, tmp_path, monkeypatch, catch_all):
    fake = FakeHTTP(default=catch_all)
    host = run_content(make_ctx, tmp_path, monkeypatch, fake)
    assert host.extra["content"]["80"]["paths"] == []
    assert host.findings == []
    assert len(fake.calls) == len(WORDS) + 2                              # wordlist + 2 calibration probes


def test_real_exposures_are_found_and_verified(make_ctx, tmp_path, monkeypatch):
    fake = FakeHTTP({
        "/.git/HEAD": (200, [], b"ref: refs/heads/main\n"),
        "/.env": (200, [], b"<html>custom 200 page</html>"),             # wrong content -> NOT flagged
        "/backup/": (200, [], b"<title>Index of /backup</title>"),
        "/admin": (302, [("location", "/login")], b""),
        "/login": (200, [], b"<title>Sign in</title><input type=password>"),
        "/db.sql": (200, [], b"-- MySQL dump\nCREATE TABLE t (id int);"),
        "/config.php": (200, [], b"<html>maintenance</html>"),             # no secrets -> NOT flagged
        "/server-status": (403, [], b"Forbidden"),
        "/old/": (301, [("location", "https://evil.org/")], b""),
    })
    host = run_content(make_ctx, tmp_path, monkeypatch, fake)
    titles = {f.title: f.severity.value for f in host.findings}
    assert titles["Git repository exposed"] == "high"
    assert titles["Database dump exposed"] == "high"
    assert titles["Directory listing enabled: /backup/"] == "medium"
    assert titles["Admin/login panel accessible"] == "low"
    assert not any(".env" in t or "Configuration" in t for t in titles)
    old = next(p for p in host.extra["content"]["80"]["paths"] if p["path"] == "/old/")
    assert old["off_host"] is True and "not followed" in old["note"]
    requested = {p for _, _, p in fake.calls}
    assert "/login" in requested and all(ip == "192.0.2.10" for ip, _, _ in fake.calls)
    assert not any(p.startswith("http") for p in requested)               # redirects never followed


def test_content_respects_scope(make_ctx, tmp_path, monkeypatch):
    fake = FakeHTTP()
    monkeypatch.setattr(content_mod, "http_get", fake)
    host = HostResult("8.8.8.8", "8.8.8.8", alive=True, services=[Service(80, name="http")])
    asyncio.run(ContentDiscovery(make_ctx(content={"wordlist": wordlist(tmp_path, "/.env")})).run(host))
    assert fake.calls == []
