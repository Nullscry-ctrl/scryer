"""Web fingerprinting: server/tech stack/CMS detection and security-header audit.

Runs on every HTTP(S) service found by portscan/services. Fetches the root page
(rate-limited, scope-checked; only same-host redirects are followed), then:
  * records technologies (name + version) in `host.technologies` for CVE matching,
  * stores per-port details in `host.extra["web"][port]`,
  * emits INFO findings for detected tech and LOW/INFO findings for missing headers.
"""
from __future__ import annotations

import asyncio
import re
import ssl
from dataclasses import asdict
from urllib.parse import urljoin, urlsplit

from scryer.models import Finding, HostResult, Service, Severity, Technology
from scryer.modules.base import Module, close_writer, register, tcp_connect

_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE

WEB_NAMES = {"http", "https", "http-proxy", "elasticsearch", "winrm"}
TLS_HINT_PORTS = {443, 8443, 9443}

# ---------------------------------------------------------------- signatures
# Header value regexes: (header, regex, name, category). Group 1 (optional) = version.
HEADER_SIGS = [
    ("server", r"nginx(?:/([\d.]+))?", "nginx", "server"),
    ("server", r"Apache(?:/([\d.]+))?", "Apache httpd", "server"),
    ("server", r"Microsoft-IIS(?:/([\d.]+))?", "Microsoft IIS", "server"),
    ("server", r"LiteSpeed", "LiteSpeed", "server"),
    ("server", r"openresty(?:/([\d.]+))?", "OpenResty", "server"),
    ("server", r"Caddy", "Caddy", "server"),
    ("server", r"gunicorn(?:/([\d.]+))?", "Gunicorn", "server"),
    ("server", r"Werkzeug(?:/([\d.]+))?", "Werkzeug", "framework"),
    ("server", r"Jetty(?:\(([\d.]+)[^)]*\))?", "Jetty", "server"),
    ("server", r"Kestrel", "Kestrel", "server"),
    ("server", r"OpenSSL/(\d+\.\d+\.\d+[a-z]?)", "OpenSSL", "library"),
    ("server", r"lighttpd(?:/([\d.]+))?", "lighttpd", "server"),
    ("server", r"squid(?:/([\d.]+))?", "Squid", "proxy"),
    ("via", r"\(squid/([\d.]+)\)", "Squid", "proxy"),
    ("via", r"varnish(?: \(Varnish/([\d.]+)\))?", "Varnish", "cdn"),
    ("server", r"MiniServ(?:/([\d.]+))?", "Webmin", "admin"),
    ("server", r"CouchDB(?:/([\d.]+))?", "CouchDB", "database"),
    ("x-jenkins", r"(\d+(?:\.\d+)+)", "Jenkins", "ci"),
    ("kbn-version", r"(\d+(?:\.\d+)+)", "Kibana", "monitoring"),
    ("kbn-name", r".", "Kibana", "monitoring"),
    ("x-owa-version", r"(\d+(?:\.\d+)+)", "Microsoft Exchange", "mail"),
    ("server", r"cloudflare", "Cloudflare", "cdn"),
    ("server", r"AmazonS3", "Amazon S3", "cdn"),
    ("x-powered-by", r"PHP(?:/([\d.]+))?", "PHP", "language"),
    ("x-powered-by", r"ASP\.NET", "ASP.NET", "framework"),
    ("x-powered-by", r"Express", "Express", "framework"),
    ("x-powered-by", r"Next\.js(?: ([\d.]+))?", "Next.js", "framework"),
    ("x-powered-by", r"Servlet(?:/([\d.]+))?", "Java Servlet", "framework"),
    ("x-aspnet-version", r"([\d.]+)", "ASP.NET", "framework"),
    ("x-aspnetmvc-version", r"([\d.]+)", "ASP.NET MVC", "framework"),
    ("x-generator", r"Drupal(?: ([\d.]+))?", "Drupal", "cms"),
    ("x-drupal-cache", r".", "Drupal", "cms"),
    ("x-drupal-dynamic-cache", r".", "Drupal", "cms"),
    ("x-pingback", r"xmlrpc\.php", "WordPress", "cms"),
    ("link", r"/wp-json/", "WordPress", "cms"),
    ("x-varnish", r".", "Varnish", "cdn"),
    ("cf-ray", r".", "Cloudflare", "cdn"),
    ("x-amz-cf-id", r".", "Amazon CloudFront", "cdn"),
]
COOKIE_SIGS = [
    (r"^PHPSESSID$", "PHP", "language"),
    (r"^JSESSIONID$", "Java", "language"),
    (r"^ASP\.NET_SessionId$", "ASP.NET", "framework"),
    (r"^laravel_session$", "Laravel", "framework"),
    (r"^ci_session$", "CodeIgniter", "framework"),
    (r"^csrftoken$", "Django", "framework"),
    (r"^connect\.sid$", "Express", "framework"),
    (r"^(wordpress_|wp-settings-)", "WordPress", "cms"),
    (r"^S?SESS[0-9a-f]{32}$", "Drupal", "cms"),
]
HTML_SIGS = [
    (r"/wp-content/|/wp-includes/", "WordPress", "cms"),
    (r"/wp-includes/[^\"']*?ver=([\d.]+)", "WordPress", "cms"),
    (r"/media/jui/|/components/com_|/media/system/js/", "Joomla", "cms"),
    (r"/sites/(?:default|all)/(?:files|themes|modules)|drupal\.js|data-drupal-|Drupal\.settings", "Drupal", "cms"),
    (r"jquery[.-]([\d]+\.[\d]+(?:\.[\d]+)?)(?:\.min)?\.js", "jQuery", "js-library"),
    (r"jquery(?:\.min)?\.js\?ver=([\d.]+)", "jQuery", "js-library"),
    (r"bootstrap(?:@|[.-])([\d]+\.[\d]+(?:\.[\d]+)?)", "Bootstrap", "js-library"),
    (r"ng-version=\"([\d.]+)\"", "Angular", "framework"),
    (r"__NEXT_DATA__", "Next.js", "framework"),
    (r"window\.__NUXT__", "Nuxt.js", "framework"),
    (r"data-reactroot|react-dom", "React", "framework"),
    (r"\bdata-v-[0-9a-f]{8}\b", "Vue.js", "framework"),
    (r"Apache Tomcat/(\d+\.\d+\.\d+)", "Apache Tomcat", "server"),
    (r"window\.grafanaBootData", "Grafana", "monitoring"),
    (r"\"buildInfo\":\{[^}]*?\"version\":\"(\d+\.\d+\.\d+)", "Grafana", "monitoring"),
    # "\A(?=...)" checks that the page is the product's before reading a generic version field. Anchored, so a
    # large page is scanned once rather than from every position.
    (r"\A(?=[\s\S]*?\"tagline\"\s*:\s*\"You Know, for Search\")[\s\S]*?\"number\"\s*:\s*\"(\d+\.\d+\.\d+)\"",
     "Elasticsearch", "database"),
    (r"id=\"com-atlassian-confluence\"", "Confluence", "app"),
    (r"\A(?=[\s\S]*?id=\"com-atlassian-confluence\")[\s\S]*?name=\"ajs-version-number\" content=\"(\d+\.\d+\.\d+)\"",
     "Confluence", "app"),
    (r"data-name=\"jira\" data-version=\"(\d+\.\d+\.\d+)\"", "Jira", "app"),
    (r"Powered by Gitea(?:</a>)?\s*Version:\s*(\d+\.\d+\.\d+)", "Gitea", "app"),
    (r"<title>[^<]*phpMyAdmin", "phpMyAdmin", "admin"),
    (r"\A(?=[\s\S]*?<title>[^<]*phpMyAdmin)[\s\S]*?[?&](?:amp;)?v=(\d+\.\d+\.\d+)", "phpMyAdmin", "admin"),
    (r"<meta content=\"GitLab\" property=\"og:site_name\"", "GitLab", "app"),
    (r"/owa/auth/(\d+\.\d+\.\d+(?:\.\d+)?)/themes/", "Microsoft Exchange", "mail"),
]
GENERATOR_MAP = [(r"WordPress", "WordPress"), (r"Joomla", "Joomla"), (r"Drupal", "Drupal")]

# ---------------------------------------------------------------- security headers
# header -> (severity if missing, title, remediation, https_only)
SEC_HEADERS = {
    "strict-transport-security": (Severity.LOW, "Missing HSTS header",
        "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on all HTTPS responses.", True),
    "content-security-policy": (Severity.LOW, "Missing Content-Security-Policy header",
        "Define a restrictive CSP (start with default-src 'self') to mitigate XSS and data injection.", False),
    "x-frame-options": (Severity.LOW, "Missing X-Frame-Options header",
        "Send 'X-Frame-Options: DENY' (or SAMEORIGIN), or CSP 'frame-ancestors', to prevent clickjacking.", False),
    "x-content-type-options": (Severity.LOW, "Missing X-Content-Type-Options header",
        "Send 'X-Content-Type-Options: nosniff' to stop MIME-type sniffing.", False),
    "referrer-policy": (Severity.INFO, "Missing Referrer-Policy header",
        "Send 'Referrer-Policy: strict-origin-when-cross-origin' (or stricter) to limit URL leakage.", False),
}


# ---------------------------------------------------------------- tiny HTTP client
async def http_get(ip, port, tls, host_header, path, timeout, ua, max_body, sni=None):
    """Minimal HTTP/1.1 GET. Returns (status, headers[(lname, value)], body bytes) or None."""
    state, r, w = await tcp_connect(ip, port, timeout + (1.5 if tls else 0),
                                    ssl=_SSL if tls else None, server_hostname=sni)
    if state != "open":
        return None
    buf = bytearray()
    try:
        w.write((f"GET {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {ua}\r\n"
                 "Accept: text/html,*/*;q=0.8\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n").encode())
        await w.drain()
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout * 4
        while len(buf) < max_body:
            left = deadline - loop.time()
            if left <= 0:
                break
            try:
                chunk = await asyncio.wait_for(r.read(65536), left)
            except (asyncio.TimeoutError, TimeoutError):
                break
            if not chunk:
                break
            buf += chunk
    except (OSError, ssl.SSLError):
        if not buf:
            return None
    finally:
        await close_writer(w)
    return parse_response(bytes(buf))


def parse_response(raw: bytes):
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", lines[0] if lines else "")
    if not m:
        return None
    headers = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip().lower(), v.strip()))
    if any(k == "transfer-encoding" and "chunked" in v.lower() for k, v in headers):
        body = _dechunk(body)
    return int(m.group(1)), headers, body


def _dechunk(data: bytes) -> bytes:
    out, i = bytearray(), 0
    while i < len(data):
        j = data.find(b"\r\n", i)
        if j < 0:
            break
        try:
            size = int(data[i:j].split(b";")[0], 16)
        except ValueError:
            return bytes(data)  # not really chunked
        if size == 0:
            break
        out += data[j + 2:j + 2 + size]
        i = j + 2 + size + 2
    return bytes(out)


# ---------------------------------------------------------------- module
@register
class WebFingerprint(Module):
    name = "web"
    description = "HTTP(S) fingerprinting: server, tech stack, CMS, security headers"

    async def run(self, host: HostResult) -> None:
        targets = [s for s in host.services if self._is_web(s)]
        if not targets:
            return
        host.extra.setdefault("web", {})
        results = await asyncio.gather(*(self._scan(host, s) for s in targets), return_exceptions=True)
        for svc, r in zip(targets, results):
            if isinstance(r, Exception):
                host.errors.append(f"web: {svc.port}: {type(r).__name__}: {r}")

    @staticmethod
    def _is_web(s: Service) -> bool:
        return s.name in WEB_NAMES or (s.banner or "").startswith("HTTP/")

    async def _fetch(self, host: HostResult, port: int, tls: bool, path: str = "/"):
        opts, cfg = self.ctx.config.web, self.ctx.config
        hname = host.hostnames[0] if host.hostnames else host.ip
        default = 443 if tls else 80
        host_header = hname if port == default else f"{hname}:{port}"
        async with self.ctx.limiter.slot():
            return await http_get(host.ip, port, tls, host_header, path, cfg.timeout,
                                  opts.get("user_agent", "Scryer/0.1"),
                                  int(opts.get("max_body_kb", 512)) * 1024,
                                  sni=host.hostnames[0] if host.hostnames else None)

    def _same_host(self, host: HostResult, netloc_host: str) -> bool:
        h = (netloc_host or "").lower()
        if h == host.ip or h in [x.lower() for x in host.hostnames]:
            # scope re-check (defense in depth)
            return self.ctx.scope.ip_allowed(host.ip) or any(self.ctx.scope.domain_allowed(x) for x in host.hostnames)
        return False

    async def _scan(self, host: HostResult, svc: Service) -> None:
        tls = svc.tls or svc.name == "https" or svc.port in TLS_HINT_PORTS
        port, path = svc.port, "/"
        url = f"{'https' if tls else 'http'}://{host.ip}:{port}/"
        redirects: list[str] = []
        resp = await self._fetch(host, port, tls, path)
        if resp is None and not tls:  # maybe TLS on a non-standard port
            tls, url = True, f"https://{host.ip}:{port}/"
            resp = await self._fetch(host, port, tls, path)
        if resp is None:
            host.errors.append(f"web: {port}: no HTTP response")
            return

        # follow same-host redirects only (scope-safe)
        for _ in range(int(self.ctx.config.web.get("max_redirects", 3))):
            status, headers, _ = resp
            loc = next((v for k, v in headers if k == "location"), None)
            if status not in (301, 302, 303, 307, 308) or not loc:
                break
            nxt = urlsplit(urljoin(url, loc))
            if not self._same_host(host, nxt.hostname):
                redirects.append(f"{urljoin(url, loc)} (off-host, not followed)")
                break
            ntls = nxt.scheme == "https"
            nport = nxt.port or (443 if ntls else 80)
            nresp = await self._fetch(host, nport, ntls, (nxt.path or "/") + (f"?{nxt.query}" if nxt.query else ""))
            redirects.append(urljoin(url, loc))
            if nresp is None:
                break
            resp, url, tls, port = nresp, urljoin(url, loc), ntls, nport

        status, headers, body = resp
        html = body.decode("utf-8", "replace")
        hdr = {}
        for k, v in headers:
            hdr[k] = f"{hdr[k]}, {v}" if k in hdr and k != "set-cookie" else v
        cookies = [v.split("=", 1)[0].strip() for k, v in headers if k == "set-cookie"]

        techs = self.detect(headers, cookies, html, svc.port)
        title = m.group(1).strip()[:200] if (m := re.search(r"<title[^>]*>(.*?)</title>", html, re.I | re.S)) else None
        present = [h for h in SEC_HEADERS if h in hdr]
        csp = hdr.get("content-security-policy", "")
        missing = []
        for h, (sev, ttl, fix, https_only) in SEC_HEADERS.items():
            if h in hdr or (https_only and not tls):
                continue
            if h == "x-frame-options" and "frame-ancestors" in csp:
                continue
            missing.append(h)

        # ---- record
        for t in techs:
            if not any(x.name == t.name and x.version == t.version and x.port == t.port for x in host.technologies):
                host.technologies.append(t)
        host.extra["web"][str(svc.port)] = {
            "url": url, "status": status, "title": title, "tls": tls, "redirects": redirects,
            "server": hdr.get("server"), "x_powered_by": hdr.get("x-powered-by"),
            "technologies": [asdict(t) for t in techs],
            "security_headers": {"present": {h: hdr[h] for h in present}, "missing": missing},
            "cookies": cookies,
        }
        for t in techs:
            v = f" {t.version}" if t.version else ""
            self.ctx.log.found(f"{host.ip}:{svc.port} web -> {t.name}{v} [{t.category}]")

        # ---- findings
        for t in techs:
            ver = f" {t.version}" if t.version else ""
            kind = "CMS" if t.category == "cms" else "Technology"
            host.findings.append(Finding(
                f"{kind} detected: {t.name}{ver}", Severity.INFO,
                f"{t.name}{ver} ({t.category}) identified via {t.source}."
                + (" Version is exposed and can be matched against known CVEs." if t.version else ""),
                "Keep it patched; remove version disclosure where possible"
                + ("; harden the CMS (update core/plugins, restrict admin paths)." if t.category == "cms" else "."),
                self.name, svc.port, evidence=t.source))
        for h in missing:
            sev, ttl, fix, _ = SEC_HEADERS[h]
            host.findings.append(Finding(
                ttl, sev, f"The response from {url} does not set the '{h}' header.",
                fix, self.name, svc.port, evidence=f"HTTP {status} {url}"))

    @staticmethod
    def detect(headers, cookies, html, port) -> list[Technology]:
        found: dict[str, Technology] = {}

        def add(name, version, cat, source):
            cur = found.get(name)
            if cur is None or (version and not cur.version):
                found[name] = Technology(name, version or None, cat, port, source)

        for hname, value in headers:
            for h, rx, name, cat in HEADER_SIGS:
                if h == hname and (m := re.search(rx, value, re.I)):
                    add(name, m.group(1) if m.groups() else None, cat, f"header:{hname}")
        for c in cookies:
            for rx, name, cat in COOKIE_SIGS:
                if re.search(rx, c):
                    add(name, None, cat, f"cookie:{c}")
        for m in re.finditer(r"<meta[^>]+name=[\"']generator[\"'][^>]*>", html, re.I):
            content = re.search(r"content=[\"']([^\"']+)", m.group(0), re.I)
            if content:
                for rx, name in GENERATOR_MAP:
                    if re.search(rx, content.group(1), re.I):
                        v = re.search(r"(\d+(?:\.\d+)+)", content.group(1))
                        add(name, v.group(1) if v else None, "cms", "html:meta-generator")
        for rx, name, cat in HTML_SIGS:
            if m := re.search(rx, html, re.I):
                add(name, m.group(1) if m.groups() else None, cat, "html:pattern")
        return list(found.values())
