"""CVE matching against detected product versions (offline dataset, strict ranges).

Inputs: host.services (product/version from banners) and host.technologies (web
fingerprinting). Every match is reported as POTENTIAL: version-based, not a
confirmed exploit. Unknown or partial versions are never flagged.

One finding per product, version and port ("12 known CVEs in OpenSSH 8.9p1, 2 exploited in
the wild"); the full list goes to host.extra["cve"] and the report. CVEs in CISA's
known-exploited catalogue come first and mark the finding as exploited.
"""
from __future__ import annotations

import re
from functools import cmp_to_key

from scryer.cvedb import CVEDatabase, describe_range, product_key, tokens, vcmp
from scryer.models import Finding, HostResult, Severity
from scryer.modules.base import Module, register

BACKPORT_RX = re.compile(r"ubuntu|debian|deb\d|\.el\d|red ?hat|centos|rocky|almalinux|suse|amzn|amazon linux|raspbian", re.I)
LABEL = "potential (version-based, not confirmed exploitable)"
TOP_IN_DESCRIPTION = 3       # CVEs spelled out in the finding; the report lists the rest
IDS_IN_EVIDENCE = 10


def cvss_severity(score: float | None) -> Severity:
    if score is None:
        return Severity.INFO
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW if score > 0 else Severity.INFO


def match_order(m: dict) -> tuple:
    """Exploited in the wild first, then the highest CVSS."""
    return (not m["kev"], -(m["cvss"] or 0), m["id"])


def _sentence(text: str, limit: int) -> str:
    text = text if len(text) <= limit else text[:limit - 3].rsplit(" ", 1)[0] + "..."
    return text if text.endswith((".", "...")) else text + "."


def newest_fix(ranges: list[dict]) -> str | None:
    """The newest 'fixed in' version among the matched ranges: upgrading to it clears all of them."""
    fixes = [r["end_excl"] for r in ranges if r.get("end_excl")]
    return max(fixes, key=cmp_to_key(lambda a, b: vcmp(tokens(a), tokens(b)))) if fixes else None


def plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


@register
class CVEMatching(Module):
    name = "cve"
    description = "Match detected product versions against an offline CVE dataset"

    def __init__(self, ctx):
        super().__init__(ctx)
        opts = ctx.config.cve
        self.db = CVEDatabase.load(opts.get("database"))  # fail fast at startup if missing
        self.min_cvss = float(opts.get("min_cvss", 0))
        self.flag_backported = bool(opts.get("flag_backported", True))

    def _candidates(self, host: HostResult):
        web = host.extra.get("web", {})
        banners = {s.port: " ".join(filter(None, [s.banner, (web.get(str(s.port)) or {}).get("server")]))
                   for s in host.services}
        seen, out = set(), []
        items = [(s.product, s.version, s.port, f"banner ({s.name})") for s in host.services if s.product]
        items += [(t.name, t.version, t.port, t.source or "web") for t in host.technologies]
        for prod, ver, port, src in items:
            pk = product_key(prod)
            if not pk or (pk, ver, port) in seen:
                continue
            seen.add((pk, ver, port))
            out.append((pk, prod, ver, port, src, banners.get(port, "")))
        # drop version-less duplicates when a versioned one exists for the same product/port
        versioned = {(pk, port) for pk, _, ver, port, _, _ in out if ver}
        return [c for c in out if c[2] or (c[0], c[3]) not in versioned]

    async def run(self, host: HostResult) -> None:
        results = []
        for pk, prod, ver, port, src, banner in self._candidates(host):
            status, hits = self.db.match(prod, ver)
            backport = bool(BACKPORT_RX.search(banner))
            entry = {"port": port, "product": self.db.data["products"].get(pk, {}).get("name", prod),
                     "product_key": pk, "version": ver, "source": src, "status": status,
                     "confidence": "low (distribution build: fixes may be backported)" if backport else "medium (upstream version string)",
                     "matches": []}
            matched_ranges: list[dict] = []
            for cve, ranges in hits:
                score = cve.get("cvss", {}).get("score")
                if score is not None and score < self.min_cvss:
                    continue
                all_r = cve["affects"][pk]
                affected = "; ".join(describe_range(r) for r in all_r[:6]) + \
                    (f"; ... ({len(all_r) - 6} more)" if len(all_r) > 6 else "")
                entry["matches"].append({"id": cve["id"], "cvss": score, "cvss_vector": cve["cvss"].get("vector"),
                                         "severity": cvss_severity(score).value, "description": cve["description"],
                                         "affected": affected, "matched_range": "; ".join(describe_range(r) for r in ranges),
                                         "url": cve["url"], "kev": bool(cve.get("kev")), "kev_date": cve.get("kev_date"),
                                         "ransomware": bool(cve.get("ransomware")), "cwe": cve.get("cwe", [])})
                matched_ranges += ranges
            entry["matches"].sort(key=match_order)
            if entry["matches"]:
                exploited = sum(m["kev"] for m in entry["matches"])
                self.ctx.log.found(f"{host.ip}:{port} cve -> {entry['product']} {ver}: "
                                   f"{plural(len(entry['matches']), 'CVE')}"
                                   + (f" ({exploited} exploited in the wild)" if exploited else ""))
                if self.flag_backported or not backport:
                    host.findings.append(self._finding(entry, matched_ranges, backport))
            results.append(entry)
        if results:
            host.extra["cve"] = results

    def _finding(self, e: dict, ranges: list[dict], backport: bool) -> Finding:
        ms = e["matches"]
        n, exploited = len(ms), sum(m["kev"] for m in ms)
        label = f"{e['product']} {e['version']}"
        top = []
        for m in ms[:TOP_IN_DESCRIPTION]:
            tags = [f"CVSS {m['cvss']}" if m["cvss"] is not None else "no CVSS score yet"]
            tags += ["exploited in the wild"] * m["kev"] + ["used by ransomware"] * m["ransomware"]
            top.append(f"{m['id']} ({', '.join(tags)}): {_sentence(m['description'], 160)}")
        description = (
            f"[{LABEL}] {label}, detected via {e['source']}, matches {plural(n, 'known CVE')}"
            + (f", {exploited} of them exploited in the wild" if exploited else "") + ". "
            + " ".join(top)
            + (f" And {n - TOP_IN_DESCRIPTION} more, listed in the report." if n > TOP_IN_DESCRIPTION else "")
            + (" The banner shows a distribution build: the vendor may have backported the fixes, so check "
               "the package version." if backport else ""))
        fixed = newest_fix(ranges)
        remediation = ((f"Upgrade {e['product']} to {fixed} or later" if fixed else f"Upgrade {e['product']} to a fixed release")
                       + " (or apply the vendor or distribution patch), then rescan. Confirm exploitability before "
                       "reporting an issue as confirmed.")
        evidence = ", ".join(f"{m['id']} ({m['cvss'] if m['cvss'] is not None else 'n/a'}"
                             + (", exploited" if m["kev"] else "") + ")" for m in ms[:IDS_IN_EVIDENCE])
        if n > IDS_IN_EVIDENCE:
            evidence += f", +{n - IDS_IN_EVIDENCE} more"
        worst = max((m["cvss"] for m in ms if m["cvss"] is not None), default=None)
        return Finding(f"{plural(n, 'known CVE')} in {label}" + (f", {exploited} exploited in the wild" if exploited else ""),
                       cvss_severity(worst), description, remediation, self.name, e["port"],
                       evidence=evidence, exploited=exploited > 0)
