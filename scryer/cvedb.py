"""Offline CVE database: product mapping, strict version matching, NVD updater.

Design goals (reliability first):
  * A CVE matches only if product AND a bounded version range/exact version match.
    Unbounded CPE entries ("all versions") are discarded at build time.
  * Detected versions need at least major.minor and at least as many numeric parts
    as every range boundary they're compared with ("1.18" vs "1.20.1" is ambiguous);
    a version that is a prefix of a boundary ("9.8" vs "9.8p1") is ambiguous too.
    Ambiguous comparisons are NOT flagged.
  * Version ranges come from NVD's CPE configurations, not hand-written.

Dataset: scryer/data/cve/cves.json (shipped, works offline); updates go to the per-user data dir.
Update:  python -m scryer cve-update        (refresh curated IDs from NVD)
         python -m scryer cve-update --add CVE-2024-1234 --product nginx
"""
from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from scryer.compat import user_data_dir

BUNDLED_DB = Path(__file__).resolve().parent / "data" / "cve" / "cves.json"   # shipped, read-only
USER_DB = user_data_dir() / "cve" / "cves.json"                                 # written by cve-update
DEFAULT_DB = BUNDLED_DB  # backwards compatibility


def default_db_path() -> Path:
    """Prefer the user's updated dataset; fall back to the bundled one."""
    return USER_DB if USER_DB.is_file() else BUNDLED_DB
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# product key -> display name, CPE vendor:product list, detection aliases (normalized), curated CVE seeds
PRODUCTS: dict[str, dict] = {
    "openssh": {"name": "OpenSSH", "cpes": ["openbsd:openssh"], "aliases": ["openssh"],
                "seeds": ["CVE-2024-6387", "CVE-2023-38408", "CVE-2023-51385", "CVE-2023-48795", "CVE-2021-41617",
                          "CVE-2020-15778", "CVE-2018-15473", "CVE-2016-6210", "CVE-2025-26465", "CVE-2025-26466",
                          "CVE-2016-0777"]},
    "nginx": {"name": "nginx", "cpes": ["f5:nginx", "nginx:nginx", "igor_sysoev:nginx"], "aliases": ["nginx"],
              "seeds": ["CVE-2021-23017", "CVE-2019-9511", "CVE-2019-9513", "CVE-2019-9516", "CVE-2022-41741",
                        "CVE-2022-41742", "CVE-2017-7529", "CVE-2013-2028", "CVE-2024-7347"]},
    "apache_httpd": {"name": "Apache HTTP Server", "cpes": ["apache:http_server"],
                     "aliases": ["apache", "apachehttpd", "apachehttpserver"],
                     "seeds": ["CVE-2021-41773", "CVE-2021-42013", "CVE-2021-40438", "CVE-2021-44790", "CVE-2022-22720",
                               "CVE-2022-31813", "CVE-2023-25690", "CVE-2024-38476", "CVE-2024-38474", "CVE-2019-0211",
                               "CVE-2021-26691", "CVE-2022-23943"]},
    "vsftpd": {"name": "vsftpd", "cpes": ["vsftpd_project:vsftpd", "beasts:vsftpd"], "aliases": ["vsftpd"],
               "seeds": ["CVE-2011-2523", "CVE-2021-3618", "CVE-2015-1419"]},
    "proftpd": {"name": "ProFTPD", "cpes": ["proftpd:proftpd", "proftpd_project:proftpd"], "aliases": ["proftpd"],
                "seeds": ["CVE-2015-3306", "CVE-2019-12815", "CVE-2020-9273", "CVE-2019-18217"]},
    "php": {"name": "PHP", "cpes": ["php:php"], "aliases": ["php"],
            "seeds": ["CVE-2019-11043", "CVE-2024-4577", "CVE-2022-31625", "CVE-2021-21703", "CVE-2024-2756",
                      "CVE-2023-3824", "CVE-2022-31626"]},
    "wordpress": {"name": "WordPress", "cpes": ["wordpress:wordpress"], "aliases": ["wordpress"],
                  "seeds": ["CVE-2022-21661", "CVE-2022-21662", "CVE-2022-21663", "CVE-2022-21664", "CVE-2023-2745",
                            "CVE-2021-39200", "CVE-2021-39201"]},
    "drupal": {"name": "Drupal", "cpes": ["drupal:drupal"], "aliases": ["drupal"],
               "seeds": ["CVE-2018-7600", "CVE-2018-7602", "CVE-2019-6340", "CVE-2014-3704", "CVE-2020-13671"]},
    "joomla": {"name": "Joomla!", "cpes": ["joomla:joomla!"], "aliases": ["joomla"],
               "seeds": ["CVE-2023-23752", "CVE-2015-8562", "CVE-2017-8917"]},
    "jquery": {"name": "jQuery", "cpes": ["jquery:jquery"], "aliases": ["jquery"],
               "seeds": ["CVE-2020-11022", "CVE-2020-11023", "CVE-2019-11358", "CVE-2015-9251"]},
    "bootstrap": {"name": "Bootstrap", "cpes": ["getbootstrap:bootstrap"], "aliases": ["bootstrap"],
                  "seeds": ["CVE-2019-8331", "CVE-2018-14040", "CVE-2018-14041", "CVE-2018-14042", "CVE-2024-6531"]},
    "mysql": {"name": "MySQL", "cpes": ["oracle:mysql", "mysql:mysql"], "aliases": ["mysql"],
              "seeds": ["CVE-2012-2122", "CVE-2016-6662"]},
    "mariadb": {"name": "MariaDB", "cpes": ["mariadb:mariadb"], "aliases": ["mariadb"],
                "seeds": ["CVE-2021-27928", "CVE-2012-2122"]},
    "exim": {"name": "Exim", "cpes": ["exim:exim"], "aliases": ["exim"],
             "seeds": ["CVE-2019-10149", "CVE-2020-28017", "CVE-2023-42115"]},
    "memcached": {"name": "memcached", "cpes": ["memcached:memcached"], "aliases": ["memcached"],
                  "seeds": ["CVE-2016-8704", "CVE-2018-1000115"]},
    "redis": {"name": "Redis", "cpes": ["redis:redis", "redislabs:redis"], "aliases": ["redis"],
              "seeds": ["CVE-2022-24834", "CVE-2021-32675"]},
    "werkzeug": {"name": "Werkzeug", "cpes": ["palletsprojects:werkzeug"], "aliases": ["werkzeug"],
                 "seeds": ["CVE-2023-25577", "CVE-2024-34069"]},
    "gunicorn": {"name": "Gunicorn", "cpes": ["gunicorn:gunicorn"], "aliases": ["gunicorn"], "seeds": ["CVE-2024-1135"]},
    "express": {"name": "Express", "cpes": ["expressjs:express", "openjsf:express"], "aliases": ["express"],
                "seeds": ["CVE-2024-29041"]},
    "nextjs": {"name": "Next.js", "cpes": ["vercel:next.js"], "aliases": ["nextjs"], "seeds": ["CVE-2025-29927"]},
    "jetty": {"name": "Eclipse Jetty", "cpes": ["eclipse:jetty"], "aliases": ["jetty"],
              "seeds": ["CVE-2021-28164", "CVE-2021-34429"]},
    "openresty": {"name": "OpenResty", "cpes": ["openresty:openresty"], "aliases": ["openresty"],
                  "seeds": ["CVE-2021-23017"]},
}
_ALIAS = {a: k for k, p in PRODUCTS.items() for a in p["aliases"]}
PRERELEASE = {"alpha", "beta", "rc", "pre", "dev", "a", "b", "snapshot"}


# ------------------------------------------------------------------ products & versions
def norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def product_key(name: str) -> str | None:
    return _ALIAS.get(norm(name))


def tokens(v: str) -> list:
    return [int(t) if t.isdigit() else t for t in re.findall(r"\d+|[a-z]+", (v or "").lower())]


def leading_numeric(t: list) -> int:
    n = 0
    for x in t:
        if not isinstance(x, int):
            break
        n += 1
    return n


def vcmp(a: list, b: list) -> int:
    """Compare token lists. Pre-release suffixes sort before the release; others after."""
    for i in range(max(len(a), len(b))):
        if i >= len(a):
            return 1 if isinstance(b[i], str) and b[i] in PRERELEASE else -1
        if i >= len(b):
            return -1 if isinstance(a[i], str) and a[i] in PRERELEASE else 1
        x, y = a[i], b[i]
        if type(x) is type(y):
            if x != y:
                return -1 if x < y else 1
        else:
            return -1 if isinstance(x, str) else 1
    return 0


def _ambiguous(v: list, bound: list) -> bool:
    """Can't decide: the detected version is less precise than the boundary (e.g. "1.18" vs "1.20.1",
    the product uses x.y.z) or is a strict prefix of it (e.g. "9.8" vs "9.8p1")."""
    return leading_numeric(v) < leading_numeric(bound) or (len(v) < len(bound) and bound[:len(v)] == v)


def range_matches(version: str, r: dict) -> bool | None:
    """True/False, or None if the detected version is too imprecise to decide."""
    v = tokens(version)
    if r.get("exact"):
        e = tokens(r["exact"])
        return None if _ambiguous(v, e) else vcmp(v, e) == 0
    checks = [("start_incl", lambda c: c >= 0), ("start_excl", lambda c: c > 0),
              ("end_incl", lambda c: c <= 0), ("end_excl", lambda c: c < 0)]
    result = True
    for key, ok in checks:
        if r.get(key):
            b = tokens(r[key])
            if _ambiguous(v, b):
                return None
            result = result and ok(vcmp(v, b))
    return result


def describe_range(r: dict) -> str:
    if r.get("exact"):
        return f"= {r['exact']}"
    parts = []
    if r.get("start_incl"):
        parts.append(f">= {r['start_incl']}")
    if r.get("start_excl"):
        parts.append(f"> {r['start_excl']}")
    if r.get("end_incl"):
        parts.append(f"<= {r['end_incl']}")
    if r.get("end_excl"):
        parts.append(f"< {r['end_excl']}")
    return ", ".join(parts)


# ------------------------------------------------------------------ database
class CVEDatabase:
    def __init__(self, data: dict, path: Path | None = None):
        self.data, self.path = data, path
        self.by_product: dict[str, list[dict]] = {}
        for c in data.get("cves", []):
            for pk in c.get("affects", {}):
                self.by_product.setdefault(pk, []).append(c)

    @classmethod
    def load(cls, path: str | Path | None = None) -> "CVEDatabase":
        p = Path(path) if path else default_db_path()
        if not p.is_file():
            raise FileNotFoundError(f"CVE database not found: {p} (run: python -m scryer cve-update)")
        return cls(json.loads(p.read_text(encoding="utf-8")), p)

    def match(self, product: str, version: str | None) -> tuple[str, list[tuple[dict, list[dict]]]]:
        """Return (status, [(cve, matching_ranges)]). status: ok | unknown-product | no-version | imprecise."""
        pk = product_key(product)
        if not pk:
            return "unknown-product", []
        if not version or leading_numeric(tokens(version)) < 2:
            return ("imprecise" if version else "no-version"), []
        hits, imprecise = [], False
        for cve in self.by_product.get(pk, []):
            matched = []
            for r in cve["affects"][pk]:
                res = range_matches(version, r)
                if res is None:
                    imprecise = True
                elif res:
                    matched.append(r)
            if matched:
                hits.append((cve, matched))
        hits.sort(key=lambda h: -(h[0].get("cvss", {}).get("score") or 0))
        return ("ok" if hits or not imprecise else "imprecise"), hits


# ------------------------------------------------------------------ NVD updater
def _cpe_vp(criteria: str) -> tuple[str, str, str, str]:
    parts = re.split(r"(?<!\\):", criteria)
    vendor, product, version, update = parts[3], parts[4], parts[5], parts[6]
    return vendor.replace("\\", ""), product.replace("\\", ""), version.replace("\\", ""), update.replace("\\", "")


def parse_nvd_cve(cve: dict) -> dict:
    """Convert an NVD 2.0 CVE object into Scryer's compact record (ranges per product key)."""
    cpe_to_key = {c: k for k, p in PRODUCTS.items() for c in p["cpes"]}
    affects: dict[str, list[dict]] = {}
    for cfg in cve.get("configurations", []):
        for node in cfg.get("nodes", []):
            if node.get("negate"):
                continue
            for m in node.get("cpeMatch", []):
                if not m.get("vulnerable"):
                    continue
                vendor, prod, ver, upd = _cpe_vp(m["criteria"])
                key = cpe_to_key.get(f"{vendor}:{prod}")
                if not key:
                    continue
                r = {k2: m[k1] for k1, k2 in (("versionStartIncluding", "start_incl"), ("versionStartExcluding", "start_excl"),
                                             ("versionEndIncluding", "end_incl"), ("versionEndExcluding", "end_excl")) if m.get(k1)}
                if not r:
                    if ver in ("*", "-", ""):
                        continue  # unbounded: would flag every version -> skip for reliability
                    r = {"exact": ver + ("" if upd in ("*", "-", "") else upd)}
                r["cpe"] = f"{vendor}:{prod}"
                if r not in affects.setdefault(key, []):
                    affects[key].append(r)
    metrics, cvss = cve.get("metrics", {}), {}
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"):
        if metrics.get(k):
            e = next((x for x in metrics[k] if x.get("type") == "Primary"), metrics[k][0])
            d = e["cvssData"]
            cvss = {"version": d.get("version"), "score": d.get("baseScore"),
                    "severity": d.get("baseSeverity") or e.get("baseSeverity"), "vector": d.get("vectorString")}
            break
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {
        "id": cve["id"], "published": cve.get("published", "")[:10], "cvss": cvss,
        "description": re.sub(r"\s+", " ", desc).strip(),
        "cwe": sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                       if d.get("value", "").startswith("CWE-")}),
        "kev": bool(cve.get("cisaExploitAdd")),
        "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
        "affects": affects,
    }


def fetch_nvd(cve_id: str, api_key: str | None = None, timeout: int = 30) -> dict | None:
    url = f"{NVD_API}?{urllib.parse.urlencode({'cveId': cve_id})}"
    req = urllib.request.Request(url, headers={"User-Agent": "Scryer-CVE-Updater", **({"apiKey": api_key} if api_key else {})})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                vulns = json.load(resp).get("vulnerabilities", [])
                return vulns[0]["cve"] if vulns else None
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 503) and attempt < 3:
                time.sleep(10 * (attempt + 1))
                continue
            raise
        except urllib.error.URLError:
            if attempt < 3:
                time.sleep(5)
                continue
            raise
    return None


def update_database(path: str | Path | None = None, extra: dict[str, list[str]] | None = None, log=print) -> Path:
    """Fetch every curated seed (plus extra {product: [ids]}) from NVD and write the dataset."""
    out = Path(path) if path else USER_DB
    seed = out if out.is_file() else default_db_path()
    api_key = os.environ.get("NVD_API_KEY")
    delay = 0.7 if api_key else 6.2          # NVD public rate limits: 5 req/30s, 50 req/30s with a key
    wanted: dict[str, set[str]] = {}
    for k, p in PRODUCTS.items():
        for cid in p["seeds"]:
            wanted.setdefault(cid, set()).add(k)
    for k, ids in (extra or {}).items():
        for cid in ids:
            wanted.setdefault(cid.upper(), set()).add(k)
    old = {}
    if seed.is_file():
        old = {c["id"]: c for c in json.loads(seed.read_text(encoding="utf-8")).get("cves", [])}
    records, failed = [], []
    for i, (cid, keys) in enumerate(sorted(wanted.items())):
        if i:
            time.sleep(delay)
        try:
            raw = fetch_nvd(cid, api_key)
        except Exception as e:
            raw = None
            log(f"  ! {cid}: {e}")
        if not raw:
            if cid in old:
                records.append(old[cid])
                log(f"  ~ {cid}: fetch failed, kept previous record")
            else:
                failed.append(cid)
            continue
        rec = parse_nvd_cve(raw)
        rec["affects"] = {k: v for k, v in rec["affects"].items() if k in keys or k in PRODUCTS}
        if not any(rec["affects"].get(k) for k in keys):
            log(f"  - {cid}: no bounded version ranges for {', '.join(sorted(keys))}; skipped")
            continue
        records.append(rec)
        log(f"  + {cid} [{rec['cvss'].get('score')}] {', '.join(f'{k}:{len(v)} range(s)' for k, v in rec['affects'].items())}")
    data = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "NVD CVE API 2.0 (curated CVE IDs; ranges from NVD CPE configurations)",
        "products": {k: {"name": p["name"], "cpes": p["cpes"]} for k, p in PRODUCTS.items()},
        "cves": sorted(records, key=lambda c: c["id"]),
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=1), encoding="utf-8")
    if failed:
        log(f"  ! not found / failed: {', '.join(failed)}")
    return out
