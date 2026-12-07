"""Service & version detection via banner grabbing and light protocol probes.

Non-intrusive: no authentication attempts, only greetings and harmless requests
(HTTP GET /, Redis PING, memcached 'version').
"""
from __future__ import annotations

import asyncio
import re
import ssl

from scryer.models import HostResult, Service
from scryer.modules.base import Module, close_writer, register, tcp_connect

TLS_PORTS = {443, 465, 636, 993, 995, 8443, 9443}
HTTP_PORTS = {80, 81, 3000, 5000, 5601, 5984, 5985, 8000, 8008, 8080, 8090, 8443, 8888, 9000, 9200, 443, 9443, 10000}

_SSL = ssl.create_default_context()
_SSL.check_hostname = False
_SSL.verify_mode = ssl.CERT_NONE


def _split_pv(s: str) -> tuple[str | None, str | None]:
    """'nginx/1.18.0' -> ('nginx', '1.18.0'); 'OpenSSH_8.9p1' -> ('OpenSSH', '8.9p1')."""
    m = re.match(r"([A-Za-z][\w.\- ]*?)[/_ ]v?(\d[\w.\-]*)", s.strip())
    return (m.group(1).strip(), m.group(2)) if m else (s.strip() or None, None)


def fingerprint(svc: Service, data: bytes) -> None:
    """Populate name/product/version from raw response bytes."""
    text = data.decode("latin-1", "replace")
    first = text.strip().splitlines()[0] if text.strip() else ""
    svc.banner = text.strip()[:300] or None

    if m := re.match(r"SSH-[\d.]+-(\S+)", text):
        svc.name = "ssh"
        svc.product, svc.version = _split_pv(m.group(1))
    elif text.startswith("HTTP/"):
        svc.name = "https" if svc.tls else "http"
        if m := re.search(r"^Server:\s*(.+?)\r?$", text, re.M | re.I):
            svc.product, svc.version = _split_pv(m.group(1))
        if svc.port in (5985, 5986) and "Microsoft-HTTPAPI" in text:
            svc.name = "winrm"
    elif data[:1] == b"\xff":
        svc.name = "telnet"
    elif first.startswith("220") and re.search(r"ftp|filezilla", first, re.I):
        svc.name = "ftp"
        if m := re.search(r"(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server|Microsoft FTP Service)[ /]*([\d.]+\w*)?", first, re.I):
            svc.product, svc.version = m.group(1), m.group(2)
    elif first.startswith("220") and re.search(r"SMTP|mail", first, re.I):
        svc.name = "smtp"
        if m := re.search(r"(Postfix|Exim|Sendmail|Microsoft ESMTP MAIL Service|OpenSMTPD)[ /]*([\d.]+\w*)?", first, re.I):
            svc.product, svc.version = m.group(1), m.group(2)
    elif first.startswith("+OK"):
        svc.name = "pop3s" if svc.tls else "pop3"
        if m := re.search(r"(Dovecot|Courier|Cyrus)", first, re.I):
            svc.product = m.group(1)
    elif first.startswith("* OK"):
        svc.name = "imaps" if svc.tls else "imap"
        if m := re.search(r"(Dovecot|Courier|Cyrus)", first, re.I):
            svc.product = m.group(1)
    elif m := re.match(r"RFB (\d{3})\.(\d{3})", text):
        svc.name, svc.product, svc.version = "vnc", "RFB", f"{int(m.group(1))}.{int(m.group(2))}"
    elif first.startswith("+PONG"):
        svc.name, svc.product = "redis", "Redis"
        svc.extra["auth_required"] = False
    elif first.startswith("-NOAUTH") or "Authentication required" in first:
        svc.name, svc.product = "redis", "Redis"
        svc.extra["auth_required"] = True
    elif m := re.match(r"VERSION ([\d.]+)", first):
        svc.name, svc.product, svc.version = "memcached", "memcached", m.group(1)
    elif len(data) > 5 and data[4] == 0x0A and b"\x00" in data[5:]:
        ver = data[5:data.index(b"\x00", 5)].decode("latin-1", "replace")
        if re.match(r"\d+\.\d+", ver):
            svc.name = "mysql"
            svc.product = "MariaDB" if "mariadb" in ver.lower() else "MySQL"
            svc.version = ver.split("-")[0]
            svc.banner = f"MySQL handshake: {ver}"


@register
class ServiceDetection(Module):
    name = "services"
    description = "Banner grabbing and version detection on open ports"

    async def run(self, host: HostResult) -> None:
        if not self.ctx.config.service_detection or not host.services:
            return
        results = await asyncio.gather(*(self._detect(host, s) for s in host.services), return_exceptions=True)
        for svc, r in zip(host.services, results):
            if isinstance(r, Exception):
                host.errors.append(f"services: {svc.port}: {type(r).__name__}: {r}")
            elif svc.product:
                ver = f" {svc.version}" if svc.version else ""
                self.ctx.log.found(f"{host.ip}:{svc.port} {svc.name} -> {svc.product}{ver}")

    async def _detect(self, host: HostResult, svc: Service) -> None:
        sni = host.hostnames[0] if host.hostnames else None
        # 1) passive banner (server speaks first) unless it's a known TLS port
        if svc.port not in TLS_PORTS:
            data = await self._exchange(host.ip, svc.port, None, None, None, read_first=True)
            if data:
                fingerprint(svc, data)
                return
        # 2) TLS + HTTP probe on TLS ports
        if svc.port in TLS_PORTS:
            data = await self._exchange(host.ip, svc.port, self._http_req(host), _SSL, sni)
            if data is not None:
                svc.tls = True
                if svc.port not in HTTP_PORTS and not data:
                    return
                if data:
                    fingerprint(svc, data)
                return
        # 3) active plaintext probes
        for probe in self._probes(host, svc.port):
            data = await self._exchange(host.ip, svc.port, probe, None, None)
            if data:
                fingerprint(svc, data)
                if svc.product or svc.name != "unknown":
                    return
        # 4) TLS on a non-standard port: plaintext got nothing useful, try a handshake
        data = await self._exchange(host.ip, svc.port, self._http_req(host), _SSL, sni)
        if data is not None:
            svc.tls, svc.banner = True, None
            svc.name = "ssl/unknown"
            if data:
                fingerprint(svc, data)

    def _http_req(self, host: HostResult) -> bytes:
        h = host.hostnames[0] if host.hostnames else host.ip
        return f"GET / HTTP/1.1\r\nHost: {h}\r\nUser-Agent: Scryer/0.1\r\nConnection: close\r\n\r\n".encode()

    def _probes(self, host: HostResult, port: int) -> list[bytes]:
        http = self._http_req(host)
        if port == 6379:
            return [b"PING\r\n"]
        if port == 11211:
            return [b"version\r\n"]
        return [http] if port in HTTP_PORTS else [http, b"\r\n"]

    async def _exchange(self, ip, port, payload, ctx, sni, read_first=False) -> bytes | None:
        """Connect, optionally send, read. Returns bytes, b'' (no data) or None (connect failed)."""
        cfg = self.ctx.config
        async with self.ctx.limiter.slot():
            state, r, w = await tcp_connect(ip, port, cfg.timeout + (1.5 if ctx else 0), ssl=ctx, server_hostname=sni)
            if state != "open":
                return None
            try:
                if payload and not read_first:
                    w.write(payload)
                    await w.drain()
                try:
                    return await asyncio.wait_for(r.read(2048), cfg.timeout + 0.5)
                except (asyncio.TimeoutError, TimeoutError):
                    return b""
            except (OSError, ssl.SSLError):
                return b""
            finally:
                await close_writer(w)
