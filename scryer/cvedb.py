"""Offline CVE database: product mapping, strict version matching, NVD updater.

Design goals (reliability first):
  * A CVE matches only if product AND a bounded version range/exact version match.
    Unbounded CPE entries ("all versions") are discarded at build time.
  * Detected versions need at least major.minor and at least as many numeric parts
    as every range boundary they're compared with ("1.18" vs "1.20.1" is ambiguous);
    a version that is a prefix of a boundary ("9.8" vs "9.8p1") is ambiguous too.
    Ambiguous comparisons are NOT flagged.
  * Version ranges come from NVD's CPE configurations, not hand-written.
  * Every CVE NVD links to a supported product is downloaded (paged product-wide queries), and
    CISA's Known Exploited Vulnerabilities catalogue marks the ones exploited in the wild.

Dataset: scryer/data/cve/cves.json (shipped, works offline); updates go to the per-user data dir.
Update:  python -m scryer cve-update                    (every product; NVD_API_KEY makes it faster)
         python -m scryer cve-update --product nginx    (only some products)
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


def _generated(path: Path) -> str:
    """The dataset's 'generated' timestamp, read from the start of the file (it is the first key)."""
    try:
        with open(path, "rb") as f:
            head = f.read(512).decode("utf-8", "replace")
    except OSError:
        return ""
    m = re.search(r'"generated"\s*:\s*"([^"]+)"', head)
    return m.group(1) if m else ""


def default_db_path() -> Path:
    """The user's updated dataset if it is at least as new as the bundled one, else the bundled one."""
    if USER_DB.is_file() and _generated(USER_DB) >= _generated(BUNDLED_DB):
        return USER_DB
    return BUNDLED_DB


NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
PAGE_SIZE = 2000            # NVD's largest resultsPerPage
MAX_DESCRIPTION = 1000
USER_AGENT = "Scryer-CVE-Updater"

# product key -> display name, NVD CPE vendor:product list, detection aliases (normalized)
PRODUCTS: dict[str, dict] = {
    "openssh": {"name": "OpenSSH", "cpes": ["openbsd:openssh"], "aliases": ["openssh"]},
    "nginx": {"name": "nginx", "cpes": ["f5:nginx", "nginx:nginx", "igor_sysoev:nginx"], "aliases": ["nginx"]},
    "apache_httpd": {"name": "Apache HTTP Server", "cpes": ["apache:http_server"],
                     "aliases": ["apache", "apachehttpd", "apachehttpserver"]},
    "vsftpd": {"name": "vsftpd", "cpes": ["vsftpd_project:vsftpd", "beasts:vsftpd"], "aliases": ["vsftpd"]},
    "proftpd": {"name": "ProFTPD", "cpes": ["proftpd:proftpd", "proftpd_project:proftpd"], "aliases": ["proftpd"]},
    "php": {"name": "PHP", "cpes": ["php:php"], "aliases": ["php"]},
    "wordpress": {"name": "WordPress", "cpes": ["wordpress:wordpress"], "aliases": ["wordpress"]},
    "drupal": {"name": "Drupal", "cpes": ["drupal:drupal"], "aliases": ["drupal"]},
    "joomla": {"name": "Joomla!", "cpes": ["joomla:joomla!"], "aliases": ["joomla"]},
    "jquery": {"name": "jQuery", "cpes": ["jquery:jquery"], "aliases": ["jquery"]},
    "bootstrap": {"name": "Bootstrap", "cpes": ["getbootstrap:bootstrap"], "aliases": ["bootstrap"]},
    "mysql": {"name": "MySQL", "cpes": ["oracle:mysql", "oracle:mysql_server", "mysql:mysql"], "aliases": ["mysql"]},
    "mariadb": {"name": "MariaDB", "cpes": ["mariadb:mariadb"], "aliases": ["mariadb"]},
    "exim": {"name": "Exim", "cpes": ["exim:exim"], "aliases": ["exim"]},
    "memcached": {"name": "memcached", "cpes": ["memcached:memcached"], "aliases": ["memcached"]},
    "redis": {"name": "Redis", "cpes": ["redis:redis", "redislabs:redis"], "aliases": ["redis"]},
    "werkzeug": {"name": "Werkzeug", "cpes": ["palletsprojects:werkzeug"], "aliases": ["werkzeug"]},
    "gunicorn": {"name": "Gunicorn", "cpes": ["gunicorn:gunicorn"], "aliases": ["gunicorn"]},
    "express": {"name": "Express", "cpes": ["expressjs:express", "openjsf:express"], "aliases": ["express"]},
    "nextjs": {"name": "Next.js", "cpes": ["vercel:next.js"], "aliases": ["nextjs"]},
    "jetty": {"name": "Eclipse Jetty", "cpes": ["eclipse:jetty"], "aliases": ["jetty"]},
    "openresty": {"name": "OpenResty", "cpes": ["openresty:openresty"], "aliases": ["openresty"]},
    "openssl": {"name": "OpenSSL", "cpes": ["openssl:openssl"], "aliases": ["openssl"]},
    "lighttpd": {"name": "lighttpd", "cpes": ["lighttpd:lighttpd"], "aliases": ["lighttpd"]},
    "squid": {"name": "Squid", "cpes": ["squid-cache:squid"], "aliases": ["squid"]},
    "varnish": {"name": "Varnish Cache", "aliases": ["varnish", "varnishcache"],
                "cpes": ["varnish_cache_project:varnish_cache", "varnish-software:varnish_cache",
                         "varnish-cache:varnish", "varnish-cache:varnish_cache"]},
    "iis": {"name": "Microsoft IIS", "cpes": ["microsoft:internet_information_services"],
            "aliases": ["microsoftiis", "iis", "internetinformationservices"]},
    "tomcat": {"name": "Apache Tomcat", "cpes": ["apache:tomcat"], "aliases": ["tomcat", "apachetomcat"]},
    "jenkins": {"name": "Jenkins", "cpes": ["jenkins:jenkins"], "aliases": ["jenkins"]},
    "grafana": {"name": "Grafana", "cpes": ["grafana:grafana"], "aliases": ["grafana"]},
    "elasticsearch": {"name": "Elasticsearch", "cpes": ["elastic:elasticsearch", "elasticsearch:elasticsearch"],
                      "aliases": ["elasticsearch"]},
    "kibana": {"name": "Kibana", "cpes": ["elastic:kibana"], "aliases": ["kibana"]},
    "confluence": {"name": "Confluence", "aliases": ["confluence", "atlassianconfluence"],
                   "cpes": ["atlassian:confluence_server", "atlassian:confluence_data_center", "atlassian:confluence"]},
    "jira": {"name": "Jira", "aliases": ["jira", "atlassianjira"],
             "cpes": ["atlassian:jira", "atlassian:jira_server", "atlassian:jira_data_center",
                      "atlassian:jira_software_data_center"]},
    "webmin": {"name": "Webmin", "cpes": ["webmin:webmin"], "aliases": ["webmin", "miniserv"]},
    "dropbear": {"name": "Dropbear SSH", "cpes": ["dropbear_ssh_project:dropbear_ssh"], "aliases": ["dropbear", "dropbearssh"]},
    "filezilla_server": {"name": "FileZilla Server", "cpes": ["filezilla-project:filezilla_server"],
                         "aliases": ["filezillaserver"]},
    "couchdb": {"name": "Apache CouchDB", "cpes": ["apache:couchdb"], "aliases": ["couchdb", "apachecouchdb"]},
    "gitea": {"name": "Gitea", "cpes": ["gitea:gitea"], "aliases": ["gitea"]},
    "phpmyadmin": {"name": "phpMyAdmin", "cpes": ["phpmyadmin:phpmyadmin"], "aliases": ["phpmyadmin"]},
}
_ALIAS = {a: k for k, p in PRODUCTS.items() for a in p["aliases"]}
# single letters are patch releases (OpenSSL 1.0.2a comes after 1.0.2), not pre-releases
PRERELEASE = {"alpha", "beta", "rc", "pre", "dev", "snapshot"}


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
class UpdateError(Exception):
    """The vulnerability data could not be updated. The previous data file is untouched."""


def _cpe_vp(criteria: str) -> tuple[str, str, str, str]:
    parts = re.split(r"(?<!\\):", criteria)
    vendor, product, version, update = parts[3], parts[4], parts[5], parts[6]
    return vendor.replace("\\", ""), product.replace("\\", ""), version.replace("\\", ""), update.replace("\\", "")


def cpe_query(vendor_product: str) -> str:
    """'joomla:joomla!' -> 'cpe:2.3:a:joomla:joomla\\!', the form NVD's virtualMatchString expects."""
    def esc(s: str) -> str:
        return re.sub(r"([^A-Za-z0-9._\-])", r"\\\1", s)
    vendor, product = vendor_product.split(":", 1)
    return f"cpe:2.3:a:{esc(vendor)}:{esc(product)}"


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
    desc = re.sub(r"\s+", " ", desc).strip()
    if len(desc) > MAX_DESCRIPTION:
        desc = desc[:MAX_DESCRIPTION - 3].rsplit(" ", 1)[0] + "..."
    kev_date = (cve.get("cisaExploitAdd") or "")[:10] or None
    return {
        "id": cve["id"], "published": cve.get("published", "")[:10], "cvss": cvss, "description": desc,
        "cwe": sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                       if d.get("value", "").startswith("CWE-")}),
        "kev": bool(kev_date), "kev_date": kev_date, "ransomware": False,
        "url": f"https://nvd.nist.gov/vuln/detail/{cve['id']}",
        "affects": affects,
    }


def fetch_json(url: str, api_key: str | None = None, timeout: int = 120) -> dict:
    """GET a JSON document, retrying rate limits and network errors. The NVD API key goes to NVD only."""
    headers = {"User-Agent": USER_AGENT}
    if api_key and url.startswith(NVD_API):
        headers["apiKey"] = api_key
    req = urllib.request.Request(url, headers=headers)
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as e:
            if e.code in (403, 429, 500, 502, 503, 504) and attempt < 3:
                time.sleep(10 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt < 3:
                time.sleep(5 * (attempt + 1))
                continue
            raise
    raise AssertionError("unreachable")


def fetch_product(cpe: str, fetch) -> list[dict]:
    """Every NVD CVE whose configurations name this vendor:product, across all result pages."""
    out, start = [], 0
    while True:
        q = urllib.parse.urlencode({"virtualMatchString": cpe_query(cpe), "resultsPerPage": PAGE_SIZE,
                                    "startIndex": start})
        page = fetch(f"{NVD_API}?{q}&noRejected")
        vulns = page.get("vulnerabilities") or []
        out += [v["cve"] for v in vulns]
        start += len(vulns)
        if not vulns or start >= int(page.get("totalResults") or 0):
            return out


def kev_catalog(fetch) -> dict[str, dict]:
    """CISA's Known Exploited Vulnerabilities: {cve_id: {"date": added, "ransomware": bool}}."""
    return {v["cveID"]: {"date": v.get("dateAdded"),
                         "ransomware": (v.get("knownRansomwareCampaignUse") or "").lower() == "known"}
            for v in fetch(KEV_URL).get("vulnerabilities", []) if v.get("cveID")}


def _compact(rec: dict) -> dict:
    """Bring a record from an older dataset up to the current format."""
    rec.setdefault("kev", False)
    rec.setdefault("kev_date", None)
    rec.setdefault("ransomware", False)
    rec["affects"] = {k: [{x: y for x, y in r.items() if x != "cpe"} for r in rs] for k, rs in rec["affects"].items()}
    return rec


def _id_order(c: dict) -> list:
    return [int(x) if x.isdigit() else x for x in c["id"].split("-")]


def _write_atomically(out: Path, data: dict) -> None:
    """One CVE per line (readable diffs), written to a temp file and swapped in."""
    head = json.dumps({k: v for k, v in data.items() if k != "cves"}, separators=(",", ":"))[:-1]
    body = ",\n".join(json.dumps(c, separators=(",", ":")) for c in data["cves"])
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(out.name + ".tmp")
    try:
        tmp.write_bytes(f'{head},"cves":[\n{body}\n]}}\n'.encode("utf-8"))
        os.replace(tmp, out)
    finally:
        tmp.unlink(missing_ok=True)


def update_database(path: str | Path | None = None, products: list[str] | None = None, log=print,
                    fetch=None, delay: float | None = None) -> Path:
    """Download every NVD CVE for `products` (default: all) and CISA's KEV catalogue, keep the previous
    records of products not refreshed (or that failed), and write the dataset atomically.
    Raises UpdateError when no product could be downloaded; the previous file is then untouched."""
    out = Path(path) if path else USER_DB
    keys = list(products) if products else list(PRODUCTS)
    unknown = [k for k in keys if k not in PRODUCTS]
    if unknown:
        raise UpdateError(f"unknown product key(s): {', '.join(unknown)}. Known: {', '.join(PRODUCTS)}")
    api_key = os.environ.get("NVD_API_KEY")
    if fetch is None:
        def fetch(url):
            return fetch_json(url, api_key)
    if delay is None:
        delay = 0.7 if api_key else 6.2          # NVD public rate limits: 5 req/30s, 50 req/30s with a key
    last = [float("-inf")]

    def nvd(url):
        wait = last[0] + delay - time.monotonic()
        if wait > 0:
            time.sleep(wait)
        try:
            return fetch(url)
        finally:
            last[0] = time.monotonic()

    # the data to keep for products not refreshed: the given file, or whichever default is newest
    seed = out if path is not None and out.is_file() else default_db_path()
    previous = json.loads(seed.read_text(encoding="utf-8")).get("cves", []) if seed.is_file() else []
    try:
        kev = kev_catalog(fetch)
        log(f"CISA: {len(kev):,} vulnerabilities known to be exploited in the wild")
    except Exception as e:  # noqa: BLE001 - any failure here only costs the fresher KEV marks
        kev = None
        log(f"  ! CISA catalogue: {e}; using NVD's exploited marks only")

    fresh: dict[str, dict] = {}
    done, errors = set(), []
    for i, key in enumerate(keys, 1):
        name = PRODUCTS[key]["name"]
        try:
            raws = [raw for cpe in PRODUCTS[key]["cpes"] for raw in fetch_product(cpe, nvd)]
        except Exception as e:  # noqa: BLE001 - one product failing must not lose the others
            errors.append(f"{name}: {e}")
            log(f"  ! [{i}/{len(keys)}] {name}: {e}; kept the previous data")
            continue
        found = set()
        for raw in raws:
            rec = parse_nvd_cve(raw)
            if rec["affects"]:
                fresh[rec["id"]] = rec
                if key in rec["affects"]:
                    found.add(rec["id"])
        done.add(key)
        log(f"  [{i}/{len(keys)}] {name}: {len(found):,} CVE{'' if len(found) == 1 else 's'}")
    if not done:
        raise UpdateError("could not download vulnerability data: " + "; ".join(errors))

    records = dict(fresh)
    for c in previous:
        keep = {k: r for k, r in c.get("affects", {}).items() if r and k in PRODUCTS and k not in done}
        if not keep:
            continue
        cur = records.get(c["id"])
        if cur is None:
            records[c["id"]] = _compact({**c, "affects": keep})
        else:
            for k, r in _compact({**c, "affects": keep})["affects"].items():
                cur["affects"].setdefault(k, r)
    if kev is not None:
        for rec in records.values():
            if hit := kev.get(rec["id"]):
                rec["kev"], rec["kev_date"], rec["ransomware"] = True, hit["date"] or rec.get("kev_date"), hit["ransomware"]

    data = {
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source": "NVD CVE API 2.0 (every CVE per product CPE; ranges from NVD CPE configurations) + CISA KEV",
        "products": {k: {"name": p["name"], "cpes": p["cpes"]} for k, p in PRODUCTS.items()},
        "cves": sorted(records.values(), key=_id_order),
    }
    _write_atomically(out, data)
    exploited = sum(1 for c in data["cves"] if c.get("kev"))
    log(f"Saved {len(data['cves']):,} CVEs ({exploited:,} exploited in the wild) to {out}")
    if errors:
        log(f"  ! Not updated, previous data kept: {'; '.join(errors)}")
    return out
