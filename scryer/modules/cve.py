"""CVE matching against detected product versions (offline dataset, strict ranges).

Inputs: host.services (product/version from banners) and host.technologies (web
fingerprinting). Every match is reported as POTENTIAL: version-based, not a
confirmed exploit. Unknown or partial versions are never flagged.
"""
from __future__ import annotations

import re

from scryer.cvedb import CVEDatabase, describe_range, product_key
from scryer.models import Finding, HostResult, Severity
from scryer.modules.base import Module, register

BACKPORT_RX = re.compile(r"ubuntu|debian|deb\d|\.el\d|red ?hat|centos|rocky|almalinux|suse|amzn|amazon linux|raspbian", re.I)
LABEL = "potential (version-based, not confirmed exploitable)"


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
            for cve, ranges in hits:
                score = cve.get("cvss", {}).get("score")
                if score is not None and score < self.min_cvss:
                    continue
                matched = "; ".join(describe_range(r) for r in ranges)
                all_r = cve["affects"][pk]
                affected = "; ".join(describe_range(r) for r in all_r[:6]) + \
                    (f"; ... ({len(all_r) - 6} more)" if len(all_r) > 6 else "")
                entry["matches"].append({"id": cve["id"], "cvss": score, "cvss_vector": cve["cvss"].get("vector"),
                                         "severity": cvss_severity(score).value, "description": cve["description"],
                                         "affected": affected, "matched_range": matched, "url": cve["url"], "kev": cve.get("kev", False),
                                         "cwe": cve.get("cwe", [])})
                if backport and not self.flag_backported:
                    continue
                desc = cve["description"]
                short = desc if len(desc) <= 280 else desc[:277].rsplit(" ", 1)[0] + "..."
                fixed = next((r["end_excl"] for r in ranges if r.get("end_excl")), None)
                host.findings.append(Finding(
                    f"Potential {cve['id']} in {entry['product']} {ver}" + (" [CISA KEV]" if cve.get("kev") else ""),
                    cvss_severity(score),
                    f"[{LABEL}] {short} Affected versions: {affected}. Matched range: {matched}. Detected {entry['product']} {ver} via {src}."
                    + (" Banner indicates a distribution build; the vendor may have backported the fix — verify the "
                       "package version." if backport else ""),
                    (f"Upgrade {entry['product']} to {fixed} or later" if fixed else f"Upgrade {entry['product']} to a fixed release")
                    + " (or apply the vendor/distribution patch), then rescan. Validate exploitability before reporting as confirmed.",
                    self.name, port,
                    evidence=f"CVSS {score} {cve['cvss'].get('vector') or ''} · {cve['url']}".strip()))
            if entry["matches"]:
                self.ctx.log.found(f"{host.ip}:{port} cve -> {entry['product']} {ver}: "
                                   + ", ".join(m["id"] for m in entry["matches"]))
            results.append(entry)
        if results:
            host.extra["cve"] = results
