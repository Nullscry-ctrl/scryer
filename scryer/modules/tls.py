"""TLS / certificate inspection.

For each TLS service:
  * certificate: subject, issuer, SANs, validity, days to expiry, key, signature algorithm,
    self-signed / trusted / hostname match;
  * protocol support: TLS 1.2/1.3 via Python's ssl, SSLv3/TLS 1.0/TLS 1.1 via a raw
    ClientHello (works even when the local OpenSSL has those protocols disabled);
  * weak cipher suites (NULL, EXPORT, anonymous, RC4, DES, 3DES) via raw ClientHellos.

Every connection goes through the shared rate limiter; scope is re-checked per service.
Results: host.extra["tls"][port]; findings with severity + remediation.
"""
from __future__ import annotations

import asyncio
import ipaddress
import os
import ssl
import struct
from datetime import datetime, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.x509.oid import NameOID

from scryer.models import Finding, HostResult, Service, Severity
from scryer.modules.base import Module, close_writer, register, tcp_connect

TLS_NAMES = {"https", "smtps", "imaps", "pop3s", "ldaps"}
TLS_PORTS = {443, 465, 636, 853, 993, 995, 8443, 9443}
EXPIRY_WARN_DAYS = 30

VERSIONS = {"SSLv3": 0x0300, "TLSv1.0": 0x0301, "TLSv1.1": 0x0302, "TLSv1.2": 0x0303, "TLSv1.3": 0x0304}

# Broad, mostly-legacy cipher list for raw protocol probes.
PROBE_CIPHERS = [0xC02F, 0xC030, 0xC02B, 0xC02C, 0xC013, 0xC014, 0xC009, 0xC00A, 0x009C, 0x009D,
                 0x002F, 0x0035, 0x0033, 0x0039, 0x000A, 0xC012, 0x0016, 0x0005, 0x0004, 0xC011,
                 0x0009, 0x0015, 0x0003, 0x0006, 0x0008, 0x0014]
WEAK_CIPHER_GROUPS = {  # name -> (severity, {id: suite name})
    "NULL": (Severity.HIGH, {0x0001: "TLS_RSA_WITH_NULL_MD5", 0x0002: "TLS_RSA_WITH_NULL_SHA",
                             0x003B: "TLS_RSA_WITH_NULL_SHA256", 0xC010: "TLS_ECDHE_RSA_WITH_NULL_SHA",
                             0xC006: "TLS_ECDHE_ECDSA_WITH_NULL_SHA"}),
    "EXPORT": (Severity.HIGH, {0x0003: "TLS_RSA_EXPORT_WITH_RC4_40_MD5", 0x0006: "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
                               0x0008: "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA", 0x0014: "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
                               0x0011: "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA"}),
    "Anonymous": (Severity.HIGH, {0x0018: "TLS_DH_anon_WITH_RC4_128_MD5", 0x001B: "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
                                  0x0034: "TLS_DH_anon_WITH_AES_128_CBC_SHA", 0x003A: "TLS_DH_anon_WITH_AES_256_CBC_SHA",
                                  0xC018: "TLS_ECDH_anon_WITH_AES_128_CBC_SHA"}),
    "RC4": (Severity.MEDIUM, {0x0005: "TLS_RSA_WITH_RC4_128_SHA", 0x0004: "TLS_RSA_WITH_RC4_128_MD5",
                              0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0xC007: "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA"}),
    "DES": (Severity.MEDIUM, {0x0009: "TLS_RSA_WITH_DES_CBC_SHA", 0x0015: "TLS_DHE_RSA_WITH_DES_CBC_SHA"}),
    "3DES": (Severity.MEDIUM, {0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0xC012: "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
                               0x0016: "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", 0xC008: "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA"}),
}


# ------------------------------------------------------------------ raw ClientHello
def build_client_hello(version: int, ciphers: list[int], sni: str | None) -> bytes:
    exts = b""
    if version >= 0x0301:
        if sni:
            name = sni.encode()
            entry = b"\x00" + struct.pack(">H", len(name)) + name
            exts += struct.pack(">HH", 0x0000, len(entry) + 2) + struct.pack(">H", len(entry)) + entry
        groups = [0x001D, 0x0017, 0x0018, 0x0019]
        g = b"".join(struct.pack(">H", x) for x in groups)
        exts += struct.pack(">HHH", 0x000A, len(g) + 2, len(g)) + g          # supported_groups
        exts += struct.pack(">HHB", 0x000B, 2, 1) + b"\x00"                   # ec_point_formats
        if version >= 0x0303:
            sigs = [0x0401, 0x0501, 0x0601, 0x0403, 0x0503, 0x0804, 0x0805, 0x0201, 0x0203]
            s = b"".join(struct.pack(">H", x) for x in sigs)
            exts += struct.pack(">HHH", 0x000D, len(s) + 2, len(s)) + s       # signature_algorithms
        exts += struct.pack(">HHB", 0xFF01, 1, 0)                              # renegotiation_info
    cs = b"".join(struct.pack(">H", c) for c in ciphers)
    body = (struct.pack(">H", version) + os.urandom(32) + b"\x00" + struct.pack(">H", len(cs)) + cs
            + b"\x01\x00" + (struct.pack(">H", len(exts)) + exts if exts else b""))
    hs = b"\x01" + struct.pack(">I", len(body))[1:] + body
    return b"\x16" + struct.pack(">HH", min(version, 0x0301), len(hs)) + hs


async def raw_hello(ip, port, version, ciphers, sni, timeout) -> tuple[int, int] | None:
    """Send a ClientHello; return (server_version, chosen_cipher) from ServerHello, or None."""
    state, r, w = await tcp_connect(ip, port, timeout)
    if state != "open":
        return None
    try:
        w.write(build_client_hello(version, ciphers, sni))
        await w.drain()
        hdr = await asyncio.wait_for(r.readexactly(5), timeout)
        if hdr[0] != 0x16:  # alert or garbage => rejected
            return None
        rec = await asyncio.wait_for(r.readexactly(struct.unpack(">H", hdr[3:5])[0]), timeout)
        if len(rec) < 42 or rec[0] != 0x02:
            return None
        server_version = struct.unpack(">H", rec[4:6])[0]
        sid_len = rec[38]
        off = 39 + sid_len
        cipher = struct.unpack(">H", rec[off:off + 2])[0]
        return server_version, cipher
    except (asyncio.IncompleteReadError, asyncio.TimeoutError, TimeoutError, OSError, struct.error, IndexError):
        return None
    finally:
        await close_writer(w)


# ------------------------------------------------------------------ ssl-module helpers
def _ctx(minv=None, maxv=None, verify=False) -> ssl.SSLContext:
    ctx = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        try:
            ctx.set_ciphers("ALL:@SECLEVEL=0")
        except ssl.SSLError:
            pass
    if minv:
        ctx.minimum_version = minv
    if maxv:
        ctx.maximum_version = maxv
    return ctx


async def ssl_connect(ip, port, ctx, sni, timeout):
    """Returns (ok, ssl_object_info | error_string)."""
    try:
        r, w = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx, server_hostname=sni), timeout)
    except ssl.SSLCertVerificationError as e:
        return False, f"verify: {e.verify_message}"
    except (ssl.SSLError, OSError, asyncio.TimeoutError, TimeoutError) as e:
        return False, f"{type(e).__name__}: {e}"
    try:
        so = w.get_extra_info("ssl_object")
        return True, {"der": so.getpeercert(binary_form=True), "version": so.version(), "cipher": so.cipher()}
    finally:
        await close_writer(w)


# ------------------------------------------------------------------ certificate parsing
def _name(n: x509.Name, oid) -> str | None:
    v = n.get_attributes_for_oid(oid)
    return v[0].value if v else None


def parse_cert(der: bytes) -> dict:
    c = x509.load_der_x509_certificate(der)
    now = datetime.now(timezone.utc)
    try:
        san = c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns = san.get_values_for_type(x509.DNSName)
        ips = [str(i) for i in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        dns, ips = [], []
    pk = c.public_key()
    if isinstance(pk, rsa.RSAPublicKey):
        key = ("RSA", pk.key_size)
    elif isinstance(pk, ec.EllipticCurvePublicKey):
        key = (f"EC ({pk.curve.name})", pk.key_size)
    elif isinstance(pk, dsa.DSAPublicKey):
        key = ("DSA", pk.key_size)
    elif isinstance(pk, ed25519.Ed25519PublicKey):
        key = ("Ed25519", 256)
    elif isinstance(pk, ed448.Ed448PublicKey):
        key = ("Ed448", 456)
    else:
        key = (type(pk).__name__, None)
    h = c.signature_hash_algorithm
    sig_oid = c.signature_algorithm_oid
    self_signed = c.issuer == c.subject
    if self_signed:
        try:
            c.verify_directly_issued_by(c)
        except InvalidSignature:
            self_signed = False
        except Exception:
            pass  # e.g. SHA-1/MD5 signatures the library refuses to verify: issuer == subject is enough
    nb, na = c.not_valid_before_utc, c.not_valid_after_utc
    return {
        "subject": c.subject.rfc4514_string(),
        "subject_cn": _name(c.subject, NameOID.COMMON_NAME),
        "issuer": c.issuer.rfc4514_string(),
        "issuer_cn": _name(c.issuer, NameOID.COMMON_NAME),
        "san_dns": dns, "san_ip": ips,
        "serial": format(c.serial_number, "x"),
        "not_before": nb.isoformat(), "not_after": na.isoformat(),
        "days_until_expiry": (na - now).days,
        "expired": na < now, "not_yet_valid": nb > now,
        "key_type": key[0], "key_size": key[1],
        "signature_algorithm": getattr(sig_oid, "_name", None) or sig_oid.dotted_string,
        "signature_hash": h.name if h else None,
        "self_signed": self_signed,
    }


def hostname_matches(cert: dict, names: list[str], ip: str) -> bool:
    def match(pattern: str, host: str) -> bool:
        p, h = pattern.lower().rstrip("."), host.lower().rstrip(".")
        if p.startswith("*."):
            return h.count(".") == p.count(".") and h.endswith(p[1:])
        return p == h
    dns = cert["san_dns"] or ([cert["subject_cn"]] if cert["subject_cn"] else [])
    for n in names:
        if any(match(p, n) for p in dns):
            return True
    try:
        return ipaddress.ip_address(ip).compressed in [ipaddress.ip_address(x).compressed for x in cert["san_ip"]]
    except ValueError:
        return False


# ------------------------------------------------------------------ module
@register
class TLSInspection(Module):
    name = "tls"
    description = "Certificate inspection, protocol versions and weak cipher detection"

    async def run(self, host: HostResult) -> None:
        svcs = [s for s in host.services if self._is_tls(host, s)]
        if not svcs:
            return
        host.extra.setdefault("tls", {})
        res = await asyncio.gather(*(self._inspect(host, s) for s in svcs), return_exceptions=True)
        for s, r in zip(svcs, res):
            if isinstance(r, Exception):
                host.errors.append(f"tls: {s.port}: {type(r).__name__}: {r}")

    @staticmethod
    def _is_tls(host: HostResult, s: Service) -> bool:
        web = host.extra.get("web", {}).get(str(s.port)) or {}
        return s.tls or s.name in TLS_NAMES or s.port in TLS_PORTS or (web.get("tls") and not web.get("redirects"))

    async def _conn(self, coro_fn, *a):
        async with self.ctx.limiter.slot():
            return await coro_fn(*a)

    async def _inspect(self, host: HostResult, svc: Service) -> None:
        if not (self.ctx.scope.ip_allowed(host.ip) or any(self.ctx.scope.domain_allowed(h) for h in host.hostnames)):
            return
        ip, port, t = host.ip, svc.port, self.ctx.config.timeout + 2
        sni = host.hostnames[0] if host.hostnames else None

        # 1) certificate (permissive context so legacy servers still answer)
        ok, info = await self._conn(ssl_connect, ip, port, _ctx(ssl.TLSVersion.MINIMUM_SUPPORTED), sni, t)
        if not ok:
            host.errors.append(f"tls: {port}: handshake failed ({info})")
            return
        svc.tls = True
        cert = parse_cert(info["der"])
        cert["hostname_match"] = hostname_matches(cert, host.hostnames, ip)
        cert["checked_names"] = host.hostnames or [ip]
        vok, verr = await self._conn(ssl_connect, ip, port, _ctx(verify=True), sni or ip, t)
        cert["trusted"] = vok or not str(verr).startswith("verify:")
        cert["trust_error"] = None if cert["trusted"] else str(verr).removeprefix("verify: ")

        # 2) protocol versions
        protocols: dict[str, bool] = {}
        for name in ("TLSv1.2", "TLSv1.3"):
            v = getattr(ssl.TLSVersion, name.replace(".", "_"))
            pok, _ = await self._conn(ssl_connect, ip, port, _ctx(v, v), sni, t)
            protocols[name] = pok
        for name in ("SSLv3", "TLSv1.0", "TLSv1.1"):
            r = await self._conn(raw_hello, ip, port, VERSIONS[name], PROBE_CIPHERS, sni, t)
            protocols[name] = bool(r and r[0] == VERSIONS[name])

        # 3) weak ciphers, probed at the highest legacy-compatible version offered
        probe_v = next((VERSIONS[n] for n in ("TLSv1.2", "TLSv1.1", "TLSv1.0", "SSLv3") if protocols.get(n)), None)
        weak: list[dict] = []
        if probe_v:
            for group, (sev, suites) in WEAK_CIPHER_GROUPS.items():
                r = await self._conn(raw_hello, ip, port, probe_v, list(suites), sni, t)
                if r and r[1] in suites:
                    weak.append({"group": group, "suite": suites[r[1]], "severity": sev.value})

        host.extra["tls"][str(port)] = {
            "negotiated": {"version": info["version"], "cipher": info["cipher"][0] if info["cipher"] else None},
            "certificate": cert,
            "protocols": {k: protocols[k] for k in VERSIONS},
            "weak_ciphers": weak,
        }
        self.ctx.log.found(f"{ip}:{port} tls -> {cert['subject_cn']} · expires in {cert['days_until_expiry']}d · "
                           + " ".join(k for k, v in protocols.items() if v))
        self._findings(host, svc, cert, protocols, weak)

    def _findings(self, host, svc, cert, protocols, weak) -> None:
        S, port, add = Severity, svc.port, host.findings.append
        ev = f"subject={cert['subject']} issuer={cert['issuer']} not_after={cert['not_after']}"

        def f(title, sev, desc, fix, evidence=ev):
            add(Finding(title, sev, desc, fix, self.name, port, evidence=evidence))

        renew = "Renew the certificate from a trusted CA and automate renewal (e.g. ACME/Let's Encrypt)."
        if cert["expired"]:
            f("TLS certificate expired", S.HIGH,
              f"The certificate expired on {cert['not_after']} ({-cert['days_until_expiry']} days ago); clients will reject it "
              "and users are trained to click through warnings.", renew)
        elif cert["days_until_expiry"] <= EXPIRY_WARN_DAYS:
            f("TLS certificate expiring soon", S.MEDIUM,
              f"The certificate expires in {cert['days_until_expiry']} days ({cert['not_after']}).", renew)
        if cert["not_yet_valid"]:
            f("TLS certificate not yet valid", S.MEDIUM, f"Certificate validity starts {cert['not_before']}.",
              "Check the server clock and certificate validity period.")
        if cert["self_signed"]:
            f("Self-signed TLS certificate", S.MEDIUM,
              "The certificate is self-signed, so clients cannot authenticate the server (MITM risk).",
              "Use a certificate issued by a trusted (public or internal enterprise) CA.")
        elif not cert["trusted"]:
            f("Untrusted TLS certificate chain", S.LOW,
              f"The certificate chain does not validate against the system trust store ({cert['trust_error']}).",
              "Serve the full chain (leaf + intermediates) and use a certificate from a trusted CA.")
        if not cert["hostname_match"]:
            f("TLS certificate hostname mismatch", S.LOW if not host.hostnames else S.MEDIUM,
              f"The certificate (CN={cert['subject_cn']}, SAN={', '.join(cert['san_dns'] + cert['san_ip']) or 'none'}) "
              f"is not valid for {', '.join(cert['checked_names'])}.",
              "Issue a certificate whose SAN covers every hostname (and IP, if accessed directly) used to reach the service.")
        if cert["signature_hash"] in ("sha1", "md5", "md2", "md4"):
            f("Weak certificate signature algorithm", S.MEDIUM,
              f"The certificate is signed with {cert['signature_algorithm']} ({cert['signature_hash'].upper()}), "
              "which is vulnerable to collision attacks.", "Reissue the certificate with SHA-256 or stronger.")
        if (cert["key_type"] == "RSA" and (cert["key_size"] or 0) < 2048) or \
           (cert["key_type"].startswith("EC") and (cert["key_size"] or 0) < 224):
            f("Weak certificate key", S.MEDIUM, f"{cert['key_type']} {cert['key_size']}-bit public key is below current minimums.",
              "Use RSA >= 2048 bits or ECDSA P-256 or stronger.")
        legacy = {"SSLv3": S.HIGH, "TLSv1.0": S.MEDIUM, "TLSv1.1": S.MEDIUM}
        for proto, sev in legacy.items():
            if protocols.get(proto):
                f(f"Deprecated protocol supported: {proto}", sev,
                  f"The service accepts {proto}" + (" (POODLE-vulnerable, fully broken)." if proto == "SSLv3"
                                                     else ", deprecated by RFC 8996 (BEAST/weak MAC constructions)."),
                  "Disable SSLv3, TLS 1.0 and TLS 1.1; allow only TLS 1.2 and TLS 1.3.", evidence=f"{proto} handshake accepted")
        if not protocols.get("TLSv1.2") and not protocols.get("TLSv1.3"):
            f("No modern TLS protocol supported", S.HIGH, "Neither TLS 1.2 nor TLS 1.3 is supported.",
              "Enable TLS 1.2 and TLS 1.3.", evidence=str(protocols))
        if weak:
            worst = max((Severity(w["severity"]) for w in weak), key=lambda s: s.rank)
            f("Weak cipher suites supported", worst,
              "The server accepts weak cipher suites: " + ", ".join(f"{w['suite']} ({w['group']})" for w in weak) + ".",
              "Restrict to AEAD suites (AES-GCM, ChaCha20-Poly1305) with ECDHE key exchange; disable NULL, EXPORT, "
              "anonymous, RC4, DES and 3DES.", evidence="; ".join(w["suite"] for w in weak))
