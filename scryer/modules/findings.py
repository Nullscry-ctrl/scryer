"""Turn detected services into findings with severity and remediation.

Rule-based for Phase 1. Phase 2 CVE matching will add findings from product/version.
"""
from __future__ import annotations

import re

from scryer.models import Finding, HostResult, Service, Severity
from scryer.modules.base import Module, register

S = Severity
# service name -> (severity, title, description, remediation)
RULES: dict[str, tuple[Severity, str, str, str]] = {
    "telnet": (S.HIGH, "Telnet service exposed",
               "Telnet transmits credentials and session data in cleartext.",
               "Disable Telnet and use SSH. If unavoidable, restrict access to a management network."),
    "ftp": (S.MEDIUM, "FTP service exposed (cleartext)",
            "FTP sends credentials and data unencrypted and is often misconfigured for anonymous access.",
            "Replace with SFTP/FTPS, disable anonymous login, and restrict by firewall."),
    "smb": (S.MEDIUM, "SMB exposed",
            "SMB is a frequent target for relay, brute-force and wormable exploits (e.g. MS17-010).",
            "Block 445/tcp at the perimeter, disable SMBv1, require SMB signing, patch regularly."),
    "netbios-ssn": (S.LOW, "NetBIOS session service exposed",
                    "NetBIOS can leak host, domain and share information.",
                    "Disable NetBIOS over TCP/IP where not required and filter 139/tcp."),
    "msrpc": (S.LOW, "Microsoft RPC endpoint mapper exposed",
              "RPC endpoint mapper enables enumeration of Windows services.",
              "Restrict 135/tcp to trusted networks."),
    "rdp": (S.MEDIUM, "RDP exposed",
            "Internet-facing RDP is heavily targeted for brute-force and exploits (e.g. BlueKeep).",
            "Place RDP behind VPN/RD Gateway, enforce NLA and MFA, apply account lockout."),
    "vnc": (S.HIGH, "VNC exposed",
            "VNC often uses weak or no authentication and unencrypted sessions.",
            "Disable or tunnel VNC over SSH/VPN; enforce strong authentication."),
    "winrm": (S.MEDIUM, "WinRM over HTTP exposed",
              "WinRM allows remote command execution; HTTP transport lacks TLS.",
              "Restrict WinRM to management hosts and use HTTPS (5986) only."),
    "redis": (S.MEDIUM, "Redis exposed",
              "Redis should never be reachable from untrusted networks.",
              "Bind Redis to localhost/private interfaces, enable AUTH/ACLs, enable protected-mode."),
    "mongodb": (S.HIGH, "MongoDB exposed",
                "Exposed MongoDB instances are frequently found without authentication.",
                "Bind to private interfaces, enable authorization, firewall 27017/tcp."),
    "elasticsearch": (S.HIGH, "Elasticsearch exposed",
                      "Elasticsearch REST API may allow unauthenticated data access.",
                      "Enable security features (auth/TLS) and restrict network access."),
    "memcached": (S.HIGH, "Memcached exposed",
                  "Memcached has no authentication by default and can be abused for data theft and amplification.",
                  "Bind to localhost, disable UDP, firewall 11211."),
    "docker": (S.CRITICAL, "Docker API exposed",
               "An unauthenticated Docker API grants root-equivalent control of the host.",
               "Disable the TCP socket or protect it with mutual TLS; never expose 2375."),
    "mysql": (S.MEDIUM, "MySQL/MariaDB exposed",
              "Database exposed to the network increases brute-force and exploit risk.",
              "Bind to private interfaces, restrict by firewall, enforce strong credentials and TLS."),
    "postgresql": (S.MEDIUM, "PostgreSQL exposed",
                   "Database exposed to the network increases brute-force and exploit risk.",
                   "Restrict listen_addresses and pg_hba.conf; firewall 5432/tcp."),
    "mssql": (S.MEDIUM, "MS SQL Server exposed",
              "Database exposed to the network increases brute-force and exploit risk.",
              "Restrict 1433/tcp to application servers; disable SA login; enforce encryption."),
    "oracle": (S.MEDIUM, "Oracle TNS listener exposed",
               "Oracle listener exposure enables SID enumeration and attacks.",
               "Restrict 1521/tcp; set listener password/valid node checking."),
    "nfs": (S.MEDIUM, "NFS exposed",
            "NFS exports may be mountable by unauthorized hosts.",
            "Restrict exports to specific hosts, use root_squash, firewall 2049/tcp."),
    "rpcbind": (S.LOW, "rpcbind exposed",
                "rpcbind discloses RPC services and can be abused for amplification.",
                "Disable if unused or restrict 111/tcp+udp."),
    "ldap": (S.LOW, "LDAP without TLS",
             "LDAP may allow anonymous binds and transmits data in cleartext.",
             "Require LDAPS/StartTLS and disable anonymous binds."),
    "http": (S.LOW, "Unencrypted HTTP service",
             "HTTP traffic can be intercepted or modified in transit.",
             "Serve over HTTPS and redirect HTTP to HTTPS with HSTS."),
    "http-proxy": (S.LOW, "Unencrypted HTTP service",
                   "HTTP traffic can be intercepted or modified in transit.",
                   "Serve over HTTPS; if this is a proxy, ensure it is not an open proxy."),
    "pop3": (S.LOW, "POP3 without TLS",
             "Mail credentials may be sent in cleartext.",
             "Use POP3S (995) or enforce STARTTLS."),
    "imap": (S.LOW, "IMAP without TLS",
             "Mail credentials may be sent in cleartext.",
             "Use IMAPS (993) or enforce STARTTLS."),
    "smtp": (S.INFO, "SMTP service exposed",
             "Mail server reachable; verify it is not an open relay.",
             "Enforce STARTTLS, disable open relay, restrict VRFY/EXPN."),
    "ssh": (S.INFO, "SSH service exposed",
            "SSH is reachable; exposure increases brute-force attempts.",
            "Use key-based auth, disable root/password login, restrict by source IP, keep patched."),
}

DEFAULT = (S.INFO, "Open port", "Port is reachable from the scanning host.",
           "Confirm the service is required; otherwise close it or restrict access by firewall.")


@register
class FindingsEngine(Module):
    name = "findings"
    description = "Classify services into findings with severity and remediation"

    async def run(self, host: HostResult) -> None:
        for svc in host.services:
            host.findings.extend(self.evaluate(svc))

    def evaluate(self, svc: Service) -> list[Finding]:
        out: list[Finding] = []
        sev, title, desc, fix = RULES.get(svc.name, DEFAULT)
        if svc.name == "redis" and svc.extra.get("auth_required") is False:
            sev, title = S.CRITICAL, "Redis exposed without authentication"
            desc = "Redis answered PING without credentials: full read/write and potential RCE."
        label = f"{title} ({svc.port}/{svc.protocol})" if title == DEFAULT[1] else title
        out.append(Finding(label, sev, desc, fix, self.name, svc.port,
                           evidence=(svc.banner or "")[:200] or None))
        if svc.product and svc.version:
            out.append(Finding(
                VERSION_TITLE, S.LOW,
                f"{svc.product} {svc.version} is advertised in the service banner, aiding targeted exploitation.",
                "Suppress version details in banners/headers (e.g. 'server_tokens off', 'ServerTokens Prod') "
                "and keep the software patched.",
                self.name, svc.port, evidence=f"{svc.product} {svc.version}"))
        return out


VERSION_TITLE = "Service version disclosed"


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def consolidate(host: HostResult) -> None:
    """Merge a banner 'Service version disclosed' finding with the web module's
    'Technology detected' finding for the same product/version/port into one LOW finding.
    Called by the engine after all modules ran, so module order doesn't matter."""
    version_fs = [f for f in host.findings if f.title == VERSION_TITLE and f.port is not None]
    for vf in version_fs:
        prod, _, ver = (vf.evidence or "").rpartition(" ")
        match = None
        for t in host.technologies:
            if t.port != vf.port or not t.version or t.version != ver:
                continue
            a, b = _norm(prod), _norm(t.name)
            if a and b and (a.startswith(b) or b.startswith(a)):
                match = t
                break
        if not match:
            continue
        label = f"{match.name} {match.version}"
        tf = next((f for f in host.findings if f.module == "web" and f.port == vf.port
                   and f.title.endswith(f": {label}")), None)
        if tf is None:
            continue
        host.findings.remove(vf)
        host.findings.remove(tf)
        host.findings.append(Finding(
            f"Version disclosed: {label}", Severity.LOW,
            f"{label} ({match.category}) is advertised in the service banner and identified via {match.source}, "
            "aiding targeted exploitation. Version can be matched against known CVEs.",
            vf.remediation, "findings+web", vf.port,
            evidence=f"banner: {prod} {ver} · {match.source}"))
