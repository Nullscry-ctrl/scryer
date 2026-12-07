"""The NVD updater: every CVE per product, CISA KEV marks, and never a broken data file."""
from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import pytest

from scryer import cvedb


def nvd(cve_id, *ranges, score=7.5, kev=None):
    """An NVD 2.0 `vulnerabilities[]` item. ranges: (vendor:product, versionEndExcluding)."""
    cve = {"id": cve_id, "published": "2024-01-02T00:00:00.000",
           "descriptions": [{"lang": "en", "value": f"{cve_id} description"}],
           "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {
               "version": "3.1", "baseScore": score, "baseSeverity": "HIGH", "vectorString": "V"}}]},
           "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
               {"vulnerable": True, "criteria": f"cpe:2.3:a:{cpe}:*:*:*:*:*:*:*:*", "versionEndExcluding": end}
               for cpe, end in ranges]}]}]}
    if kev:
        cve["cisaExploitAdd"] = kev
    return {"cve": cve}


class FakeNVD:
    """Serves NVD pages per virtualMatchString and the CISA KEV catalogue; records every URL."""

    def __init__(self, by_cpe=None, kev=None, fail=()):
        self.by_cpe, self.fail, self.urls = by_cpe or {}, set(fail), []
        self.kev = {"vulnerabilities": kev or []}

    def __call__(self, url):
        self.urls.append(url)
        if url == cvedb.KEV_URL:
            if "kev" in self.fail:
                raise OSError("KEV catalogue unreachable")
            return self.kev
        q = parse_qs(urlsplit(url).query)
        key = q["virtualMatchString"][0].split(":", 3)[3]
        if key in self.fail:
            raise OSError(f"{key} unreachable")
        items = self.by_cpe.get(key, [])
        start, size = int(q["startIndex"][0]), int(q["resultsPerPage"][0])
        page = items[start:start + size]
        return {"resultsPerPage": len(page), "startIndex": start, "totalResults": len(items),
                "vulnerabilities": page}


def run_update(tmp_path, fake, **kw):
    out = tmp_path / "cves.json"
    if not out.exists():  # otherwise the update starts from the bundled data, as it should for users
        out.write_text('{"cves": []}', encoding="utf-8")
    path =cvedb.update_database(out, fetch=fake, delay=0, log=kw.pop("log", lambda *_: None), **kw)
    return json.loads(path.read_text(encoding="utf-8"))


def ids(data):
    return [c["id"] for c in data["cves"]]


def test_update_pages_through_every_result(tmp_path, monkeypatch):
    monkeypatch.setattr(cvedb, "PAGE_SIZE", 2)
    fake = FakeNVD({"f5:nginx": [nvd(f"CVE-2024-000{i}", ("f5:nginx", "1.20.1")) for i in range(3)]})
    data = run_update(tmp_path, fake, products=["nginx"])
    assert ids(data) == ["CVE-2024-0000", "CVE-2024-0001", "CVE-2024-0002"]
    starts = [parse_qs(urlsplit(u).query)["startIndex"][0] for u in fake.urls if "f5%3Anginx" in u]
    assert starts == ["0", "2"]


def test_every_cpe_of_a_product_is_queried(tmp_path):
    fake = FakeNVD({"f5:nginx": [nvd("CVE-2024-0001", ("f5:nginx", "1.20.1"))],
                    "nginx:nginx": [nvd("CVE-2013-2028", ("nginx:nginx", "1.4.1"))]})
    data = run_update(tmp_path, fake, products=["nginx"])
    assert ids(data) == ["CVE-2013-2028", "CVE-2024-0001"]


def test_cve_on_two_products_is_stored_once_with_both(tmp_path):
    both = nvd("CVE-2021-23017", ("f5:nginx", "1.21.0"), ("openresty:openresty", "1.19.3.2"))
    fake = FakeNVD({"f5:nginx": [both], "openresty:openresty": [both]})
    data = run_update(tmp_path, fake, products=["nginx", "openresty"])
    assert ids(data) == ["CVE-2021-23017"]
    assert set(data["cves"][0]["affects"]) == {"nginx", "openresty"}


def test_kev_catalog_marks_exploited_and_ransomware(tmp_path):
    fake = FakeNVD({"f5:nginx": [nvd("CVE-2024-0001", ("f5:nginx", "1.20.1")),
                                 nvd("CVE-2024-0002", ("f5:nginx", "1.20.1"), kev="2024-05-01")]},
                   kev=[{"cveID": "CVE-2024-0001", "dateAdded": "2024-03-04", "knownRansomwareCampaignUse": "Known"}])
    data = run_update(tmp_path, fake, products=["nginx"])
    first, second = data["cves"]
    assert (first["kev"], first["kev_date"], first["ransomware"]) == (True, "2024-03-04", True)
    assert (second["kev"], second["kev_date"], second["ransomware"]) == (True, "2024-05-01", False)


def test_unreachable_kev_catalog_still_uses_nvd_marks(tmp_path):
    fake = FakeNVD({"f5:nginx": [nvd("CVE-2024-0002", ("f5:nginx", "1.20.1"), kev="2024-05-01")]}, fail={"kev"})
    data = run_update(tmp_path, fake, products=["nginx"])
    assert data["cves"][0]["kev"] is True


def seed_db(tmp_path, *records):
    path = tmp_path / "cves.json"
    path.write_text(json.dumps({"products": {}, "cves": list(records)}), encoding="utf-8")
    return path


def old(cve_id, key, end="1.0.0"):
    return {"id": cve_id, "cvss": {"score": 5.0}, "description": "old", "kev": False,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}", "affects": {key: [{"end_excl": end}]}}


def test_failed_product_keeps_previous_records(tmp_path):
    seed_db(tmp_path, old("CVE-2000-0001", "nginx"), old("CVE-2000-0002", "openssh"))
    lines = []
    fake = FakeNVD({"openbsd:openssh": [nvd("CVE-2024-6387", ("openbsd:openssh", "9.8"))]}, fail={"f5:nginx"})
    data = run_update(tmp_path, fake, products=["nginx", "openssh"], log=lines.append)
    assert ids(data) == ["CVE-2000-0001", "CVE-2024-6387"]       # old nginx kept, old openssh replaced
    assert any("nginx" in line and "kept" in line for line in lines)


def test_products_argument_refreshes_only_those(tmp_path):
    seed_db(tmp_path, old("CVE-2000-0001", "nginx"), old("CVE-2000-0002", "openssh"))
    fake = FakeNVD({"f5:nginx": [nvd("CVE-2024-0001", ("f5:nginx", "1.20.1"))]})
    data = run_update(tmp_path, fake, products=["nginx"])
    assert ids(data) == ["CVE-2000-0002", "CVE-2024-0001"]
    assert not any("openssh" in u for u in fake.urls)


def test_first_update_starts_from_bundled_data(tmp_path):
    out = tmp_path / "fresh" / "cves.json"
    cvedb.update_database(out, products=["nginx"], fetch=FakeNVD(), delay=0, log=lambda *_: None)
    data = json.loads(out.read_text(encoding="utf-8"))
    assert "CVE-2024-6387" in ids(data)                   # OpenSSH, carried over from the bundled data
    assert not any("nginx" in c["affects"] for c in data["cves"])   # nginx refreshed: NVD had nothing


def test_update_that_reaches_nothing_leaves_data_untouched(tmp_path):
    path = seed_db(tmp_path, old("CVE-2000-0001", "nginx"))
    before = path.read_bytes()
    fake = FakeNVD(fail={"f5:nginx", "nginx:nginx", "igor_sysoev:nginx", "kev"})
    with pytest.raises(cvedb.UpdateError, match="unreachable"):
        cvedb.update_database(path, products=["nginx"], fetch=fake, delay=0, log=lambda *_: None)
    assert path.read_bytes() == before
    assert not list(tmp_path.glob("*.tmp"))


def test_unknown_product_is_refused(tmp_path):
    with pytest.raises(cvedb.UpdateError, match="lighttpdd"):
        cvedb.update_database(tmp_path / "x.json", products=["lighttpdd"], fetch=FakeNVD(), delay=0)


def test_newer_bundled_data_wins_over_older_user_data(tmp_path, monkeypatch):
    bundled, user = tmp_path / "bundled.json", tmp_path / "user.json"
    bundled.write_text('{"generated":"2026-12-07T10:00:00+00:00","cves":[]}', encoding="utf-8")
    user.write_text('{\n "generated": "2025-06-01T10:00:00+00:00",\n "cves": []}', encoding="utf-8")
    monkeypatch.setattr(cvedb, "BUNDLED_DB", bundled)
    monkeypatch.setattr(cvedb, "USER_DB", user)
    assert cvedb.default_db_path() == bundled            # an old v0.3 update must not hide new data
    user.write_text('{"generated":"2026-12-08T09:00:00+00:00","cves":[]}', encoding="utf-8")
    assert cvedb.default_db_path() == user


def test_cpe_query_escapes_special_characters():
    assert cvedb.cpe_query("joomla:joomla!") == "cpe:2.3:a:joomla:joomla\\!"
    assert cvedb.cpe_query("vercel:next.js") == "cpe:2.3:a:vercel:next.js"


def test_api_key_goes_only_to_nvd(monkeypatch):
    sent = []

    class Resp:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def read(self):
            return b"{}"

    monkeypatch.setattr(cvedb.urllib.request, "urlopen", lambda req, timeout: sent.append(req) or Resp())
    cvedb.fetch_json(cvedb.KEV_URL, api_key="secret")
    cvedb.fetch_json(cvedb.NVD_API + "?x=1", api_key="secret")
    assert [r.get_header("Apikey") for r in sent] == [None, "secret"]


def test_cli_update_passes_products_and_reports_failure(monkeypatch):
    from scryer import cli
    calls = []

    def fake_update(path, products, log):
        calls.append((path, products))
        raise cvedb.UpdateError("could not download vulnerability data: nginx: offline")

    monkeypatch.setattr(cvedb, "update_database", fake_update)
    assert cli.main(["cve-update", "--product", "nginx", "openssh"]) == cli.EXIT_CONFIG
    assert calls == [(None, ["nginx", "openssh"])]


def test_a_newer_bundled_dataset_backs_up_failed_products_over_an_old_user_file(tmp_path, monkeypatch):
    bundled, user = tmp_path / "bundled.json", tmp_path / "user.json"
    bundled.write_text(json.dumps({"generated": "2026-12-07T10:00:00+00:00",
                                   "cves": [old("CVE-2024-6387", "openssh", "9.8p1")]}), encoding="utf-8")
    user.write_text(json.dumps({"generated": "2025-01-01T10:00:00+00:00",
                                "cves": [old("CVE-2016-6210", "openssh", "7.3")]}), encoding="utf-8")
    monkeypatch.setattr(cvedb, "BUNDLED_DB", bundled)
    monkeypatch.setattr(cvedb, "USER_DB", user)
    fake = FakeNVD({"f5:nginx": [nvd("CVE-2024-0001", ("f5:nginx", "1.20.1"))]}, fail={"openbsd:openssh"})
    cvedb.update_database(products=["nginx", "openssh"], fetch=fake, delay=0, log=lambda *_: None)
    data = json.loads(user.read_text(encoding="utf-8"))
    assert ids(data) == ["CVE-2024-0001", "CVE-2024-6387"]     # OpenSSH failed: kept from the newer bundled data
