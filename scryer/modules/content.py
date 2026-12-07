"""Content / directory discovery against HTTP(S) services.

* Wordlist-driven (default: scryer/data/wordlists/common.txt, configurable).
* Rate-limited via the shared limiter; scope re-checked; redirects are recorded,
  never followed (so we never leave the in-scope host).
* Soft-404 calibration: a random path is requested first and responses that look
  like it are discarded, so "200 for everything" servers don't flood the report.
* Sensitive hits are verified against the body (e.g. .git/HEAD must contain a ref).
"""
from __future__ import annotations

import asyncio
import re
import secrets
from pathlib import Path
from urllib.parse import urljoin, urlsplit

from scryer.models import Finding, HostResult, Service, Severity
from scryer.modules.base import Module, register
from scryer.modules.web import TLS_HINT_PORTS, WebFingerprint, http_get

DEFAULT_WORDLIST = Path(__file__).resolve().parent.parent / "data" / "wordlists" / "common.txt"
DEFAULT_STATUS = [200, 204, 301, 302, 307, 308, 401, 403]
LISTING_RX = re.compile(r"<title>\s*(Index of /|Directory listing for)", re.I)

S = Severity
# (path regex, category, body-verify regex or None, severity when accessible, title, description, remediation)
RULES = [
    (r"^/\.git(/|$)", "source-control", r"ref: refs/|\[core\]|^[0-9a-f]{40}", S.HIGH, "Git repository exposed",
     "The .git directory is web-accessible; full source code and history (often with secrets) can be reconstructed.",
     "Remove .git from the web root or deny access to /.git/ in the web server configuration; rotate any secrets in the history."),
    (r"^/\.(svn|hg)(/|$)", "source-control", None, S.HIGH, "Version-control metadata exposed",
     "SVN/Mercurial metadata is web-accessible and can leak source code.",
     "Remove VCS metadata from the web root and block dot-directories."),
    (r"^/\.env", "secrets", r"^[A-Z0-9_]+\s*=", S.HIGH, "Environment file (.env) exposed",
     "The .env file is downloadable and typically contains credentials, API keys and secrets.",
     "Move .env outside the web root, block dotfiles, and rotate every secret it contained."),
    (r"^/\.(htpasswd|DS_Store)$|^/web\.config$|^/\.htaccess$", "secrets", None, S.MEDIUM, "Sensitive server file exposed",
     "A server configuration/metadata file is downloadable and can leak credentials or file structure.",
     "Deny access to dotfiles and server configuration files."),
    (r"\.(sql)$", "backup", None, S.HIGH, "Database dump exposed",
     "A database dump is downloadable from the web root.",
     "Remove dumps from the web root immediately and store backups outside of any served directory."),
    (r"^/backups?(/|$)|\.(zip|tar\.gz|bak)$", "backup", None, S.MEDIUM, "Backup file/directory exposed",
     "Backup artifacts are reachable and may contain source code, configuration or data.",
     "Remove backups from the web root; store them in protected, non-served locations."),
    (r"^/(config(/|\.php|\.json)?|settings\.py|appsettings\.json)$", "config",
     r"<\?php|passw|secret|token|api[_-]?key|connectionstring|^\s*[\[{]|^\s*[A-Za-z_]+\s*=", S.MEDIUM, "Configuration resource exposed",
     "A configuration path is accessible and may disclose credentials or internal settings.",
     "Restrict access to configuration files and keep them outside the web root."),
    (r"^/(server-status|server-info|phpinfo\.php|info\.php|actuator(/env)?|metrics|debug|console)$", "info-disclosure",
     None, S.MEDIUM, "Diagnostic/debug endpoint exposed",
     "A diagnostic endpoint discloses internal configuration, environment or runtime details.",
     "Disable debug/diagnostic endpoints in production or restrict them to trusted IPs with authentication."),
    (r"^/(admin|administrator|wp-admin|wp-login\.php|login(\.php)?|user/login|phpmyadmin|manager/html|cpanel|dashboard)/?$",
     "admin", None, S.LOW, "Admin/login panel accessible",
     "An administrative or login interface is reachable and is a target for brute-force and credential stuffing.",
     "Restrict admin panels by IP/VPN, enforce MFA and strong passwords, and enable lockout/rate limiting."),
    (r"^/(api|api/v1|graphql|swagger(-ui\.html|\.json)?|openapi\.json|api-docs)/?$", "api", None, S.INFO,
     "API endpoint / documentation discovered",
     "An API endpoint or its documentation is reachable; review it for unauthenticated or excessive functionality.",
     "Require authentication on APIs, disable public API docs in production unless intended."),
]


def load_wordlist(path: str | None) -> list[str]:
    p = Path(path) if path else DEFAULT_WORDLIST
    if not p.is_file():
        raise FileNotFoundError(f"wordlist not found: {p}")
    out, seen = [], set()
    for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
        w = line.strip()
        if not w or w.startswith("#"):
            continue
        w = w if w.startswith("/") else "/" + w
        if w not in seen:
            seen.add(w)
            out.append(w)
    return out


def _title(body: str) -> str | None:
    m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    return re.sub(r"\s+", " ", m.group(1)).strip()[:120] if m else None


@register
class ContentDiscovery(Module):
    name = "content"
    description = "Wordlist-based content/directory discovery on HTTP(S) services"

    async def run(self, host: HostResult) -> None:
        services = [s for s in host.services if WebFingerprint._is_web(s)]
        if not services:
            return
        opts = self.ctx.config.content
        words = load_wordlist(opts.get("wordlist"))[: int(opts.get("max_paths", 500))]
        host.extra.setdefault("content", {})
        res = await asyncio.gather(*(self._scan(host, s, words) for s in services), return_exceptions=True)
        for svc, r in zip(services, res):
            if isinstance(r, Exception):
                host.errors.append(f"content: {svc.port}: {type(r).__name__}: {r}")

    def _tls(self, host: HostResult, svc: Service) -> bool:
        web = host.extra.get("web", {}).get(str(svc.port))
        if web and web.get("tls") and not web.get("redirects"):
            return True
        return svc.tls or svc.name == "https" or svc.port in TLS_HINT_PORTS

    async def _get(self, host: HostResult, port: int, tls: bool, path: str):
        cfg, opts = self.ctx.config, self.ctx.config.content
        hname = host.hostnames[0] if host.hostnames else host.ip
        hh = hname if port == (443 if tls else 80) else f"{hname}:{port}"
        async with self.ctx.limiter.slot():
            return await http_get(host.ip, port, tls, hh, path, cfg.timeout,
                                  self.ctx.config.web.get("user_agent", "Scryer/0.1"),
                                  int(opts.get("max_body_kb", 64)) * 1024,
                                  sni=host.hostnames[0] if host.hostnames else None)

    def _on_host(self, host: HostResult, url: str) -> bool:
        h = (urlsplit(url).hostname or "").lower()
        return h == host.ip or h in [x.lower() for x in host.hostnames]

    async def _scan(self, host: HostResult, svc: Service, words: list[str]) -> None:
        # defense in depth: never probe out of scope
        if not (self.ctx.scope.ip_allowed(host.ip) or any(self.ctx.scope.domain_allowed(h) for h in host.hostnames)):
            return
        tls = self._tls(host, svc)
        base = f"{'https' if tls else 'http'}://{host.hostnames[0] if host.hostnames else host.ip}:{svc.port}"
        keep = set(int(x) for x in self.ctx.config.content.get("status_codes", DEFAULT_STATUS))

        # soft-404 calibration with two random paths (file-like and dir-like)
        baselines = []
        for probe in (f"/{secrets.token_hex(8)}", f"/{secrets.token_hex(8)}/"):
            r = await self._get(host, svc.port, tls, probe)
            if r:
                baselines.append((r[0], len(r[2]), self._loc(r[1])))

        def is_soft404(status, length, loc) -> bool:
            for bs, bl, bloc in baselines:
                if status == bs and status in keep:
                    if loc or bloc:
                        if bool(loc) == bool(bloc):
                            return True
                    elif abs(length - bl) <= max(32, bl * 0.05):
                        return True
            return False

        async def probe(path: str):
            r = await self._get(host, svc.port, tls, path)
            if r is None:
                return None
            status, headers, body = r
            loc = self._loc(headers)
            if status not in keep or is_soft404(status, len(body), loc):
                return None
            text = body.decode("utf-8", "replace")
            entry = {"path": path, "status": status, "length": len(body), "title": _title(text)}
            if loc:
                full = urljoin(base + path, loc)
                entry["location"] = full
                entry["off_host"] = not self._on_host(host, full)
                entry["note"] = "redirect (not followed)" + (" — OFF-HOST" if entry["off_host"] else "")
            if status == 200 and LISTING_RX.search(text):
                entry["directory_listing"] = True
            return entry, text

        results = await asyncio.gather(*(probe(w) for w in words), return_exceptions=True)
        found = []
        for w, r in zip(words, results):
            if isinstance(r, Exception):
                host.errors.append(f"content: {svc.port}{w}: {type(r).__name__}: {r}")
            elif r:
                entry, text = r
                self._classify(host, svc, base, entry, text)
                found.append(entry)
                self.ctx.log.found(f"{host.ip}:{svc.port} {entry['status']} {w}"
                                   + (f" -> {entry['location']}" if entry.get("location") else ""))
        found.sort(key=lambda e: e["path"])
        host.extra["content"][str(svc.port)] = {
            "base_url": base, "requested": len(words), "wildcard": any(b[0] == 200 for b in baselines),
            "paths": found,
        }

    @staticmethod
    def _loc(headers) -> str | None:
        return next((v for k, v in headers if k == "location"), None)

    def _classify(self, host, svc, base, entry, text) -> None:
        path, status = entry["path"], entry["status"]
        url = base + path
        if entry.get("directory_listing"):
            entry["category"] = "directory-listing"
            host.findings.append(Finding(
                f"Directory listing enabled: {path}", S.MEDIUM,
                f"{url} returns an auto-generated directory index, exposing file names and contents.",
                "Disable directory indexing (Apache 'Options -Indexes', nginx 'autoindex off') and add index files.",
                self.name, svc.port, evidence=f"HTTP {status} {url} · {entry.get('title') or ''}".strip(" ·")))
        for rx, cat, verify, sev, title, desc, fix in RULES:
            if not re.search(rx, path, re.I):
                continue
            entry.setdefault("category", cat)
            if 200 <= status < 300:
                if verify and not re.search(verify, text, re.M | re.I):
                    entry["note"] = "content did not match expected signature"
                    return
                if entry.get("directory_listing") and cat == "backup":
                    return  # already reported as directory listing
                ev = f"HTTP {status} {url} ({entry['length']} bytes)"
                prev = next((f for f in host.findings if f.module == self.name and f.port == svc.port
                             and f.title == title), None)
                if prev:  # one finding per issue per service; accumulate affected paths
                    prev.evidence = f"{prev.evidence}\n{ev}"
                    prev.description = prev.description.replace(" URL: ", " URLs: ", 1) + f", {url}"
                else:
                    host.findings.append(Finding(title, sev, f"{desc} URL: {url}", fix,
                                                 self.name, svc.port, evidence=ev))
            elif status in (401, 403):
                entry["note"] = "exists, access denied"
                host.findings.append(Finding(
                    f"{'Protected admin panel' if cat == 'admin' else 'Restricted resource present'}: {path}", S.INFO,
                    f"{url} exists but returns {status}. Access control is in place; confirm it cannot be bypassed.",
                    fix if cat == "admin" else "Prefer removing sensitive resources entirely rather than only denying access.",
                    self.name, svc.port, evidence=f"HTTP {status} {url}"))
            elif entry.get("location"):
                if cat == "admin" and not entry.get("off_host"):
                    host.findings.append(Finding(
                        f"Admin/login path redirects: {path}", S.INFO,
                        f"{url} redirects to {entry['location']}, indicating an administrative interface.",
                        fix, self.name, svc.port, evidence=f"HTTP {status} -> {entry['location']}"))
            return
