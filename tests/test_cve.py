"""CVE matching: version maths and, above all, the cases that must NOT match."""
from __future__ import annotations

import asyncio
import json

import pytest

from scryer.cvedb import CVEDatabase, parse_nvd_cve, range_matches, tokens, vcmp
from scryer.models import HostResult, Service, Technology


def cmp(a, b):
    return vcmp(tokens(a), tokens(b))


@pytest.mark.parametrize("a,b,expected", [
    ("1.18.0", "1.20.1", -1), ("1.20.1", "1.20.1", 0), ("1.20.10", "1.20.9", 1),   # numeric, not lexical
    ("2.4.41", "2.4.5", 1), ("8.9p1", "9.8p1", -1), ("9.8p1", "9.8", 1), ("9.3p2", "9.3p1", 1),
    ("2.0.0-beta1", "2.0.0", -1), ("2.0.0rc1", "2.0.0", -1), ("1.0.2k", "1.0.2", 1),
    ("1.0.2a", "1.0.2", 1), ("1.0.2b", "1.0.2a", 1),                                # OpenSSL letter releases
])
def test_version_compare(a, b, expected):
    assert cmp(a, b) == expected
    assert cmp(b, a) == -expected


RANGE = {"start_incl": "0.6.18", "end_excl": "1.20.1"}


@pytest.mark.parametrize("version,expected", [
    ("1.18.0", True), ("0.6.18", True), ("1.20.0", True),
    ("1.20.1", False),          # the fix itself
    ("1.21.0", False),          # past the fix
    ("0.6.17", False),          # before the affected range
    ("1.20", None),             # prefix of a boundary -> ambiguous, never True
    ("1", None),
])
def test_range_matching(version, expected):
    assert range_matches(version, RANGE) is expected


def test_exact_and_inclusive_bounds():
    assert range_matches("2.4.49", {"exact": "2.4.49"}) is True
    assert range_matches("2.4.50", {"exact": "2.4.49"}) is False
    assert range_matches("2.4", {"exact": "2.4.49"}) is None
    assert range_matches("9.8", {"start_incl": "8.6", "end_incl": "9.8"}) is True
    assert range_matches("9.8p1", {"start_incl": "8.6", "end_incl": "9.8"}) is False  # 9.8p1 is the fix
    assert range_matches("8.5", {"start_excl": "8.5", "end_excl": "9.0"}) is False


@pytest.fixture
def db():
    data = {"products": {"nginx": {"name": "nginx"}, "openssh": {"name": "OpenSSH"}},
            "cves": [
                {"id": "CVE-TEST-1", "cvss": {"score": 7.7, "vector": "V"}, "description": "nginx bug",
                 "url": "u", "affects": {"nginx": [RANGE]}},
                {"id": "CVE-TEST-2", "cvss": {"score": 9.8}, "description": "exact", "url": "u",
                 "affects": {"nginx": [{"exact": "1.18.0"}]}},
                {"id": "CVE-TEST-3", "cvss": {"score": 8.1}, "description": "ssh", "url": "u",
                 "affects": {"openssh": [{"start_incl": "8.5p1", "end_excl": "9.8p1"}]}},
            ]}
    return CVEDatabase(data)


def test_db_match_in_range(db):
    status, hits = db.match("nginx", "1.18.0")
    assert status == "ok"
    assert [c["id"] for c, _ in hits] == ["CVE-TEST-2", "CVE-TEST-1"]  # sorted by CVSS


@pytest.mark.parametrize("product,version,status", [
    ("nginx", "1.21.6", "ok"),            # past the fix -> no hits
    ("nginx", "0.5.0", "ok"),             # before range -> no hits
    ("nginx", "1", "imprecise"),          # major only
    ("nginx", "1.18", "imprecise"),       # prefix of 1.18.0 / 1.20.1 boundaries
    ("nginx", None, "no-version"),
    ("nginx", "", "no-version"),
    ("Caddy", "2.7.6", "unknown-product"),
    ("OpenSSH", "9.8p1", "ok"),           # fixed release
])
def test_db_must_not_flag(db, product, version, status):
    got_status, hits = db.match(product, version)
    assert got_status == status
    assert hits == []


def test_alias_normalization(db):
    assert db.match("OpenSSH", "8.9p1")[1] and db.match("open-ssh", "8.9p1")[1]


def test_parse_nvd_drops_unbounded_and_non_vulnerable():
    nvd = {"id": "CVE-X", "descriptions": [{"lang": "en", "value": "d"}],
           "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL",
                                                                          "version": "3.1", "vectorString": "V"}}]},
           "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [
               {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*"},                       # unbounded
               {"vulnerable": False, "criteria": "cpe:2.3:a:f5:nginx:1.0.0:*:*:*:*:*:*:*"},                  # not vulnerable
               {"vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:8.9:p1:*:*:*:*:*:*"},             # exact + update
               {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.2.3"},
               {"vulnerable": True, "criteria": "cpe:2.3:a:unknown:thing:1.0:*:*:*:*:*:*:*"}]},
               {"negate": True, "cpeMatch": [{"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:9.9.9:*:*:*:*:*:*:*"}]}]}]}
    rec = parse_nvd_cve(nvd)
    assert rec["cvss"]["score"] == 9.8
    assert rec["affects"] == {"nginx": [{"end_excl": "1.2.3"}], "openssh": [{"exact": "8.9p1"}]}
    assert (rec["kev"], rec["kev_date"], rec["ransomware"]) == (False, None, False)


def test_bundled_dataset_sanity():
    """Spot-check real NVD data shipped with Scryer."""
    db = CVEDatabase.load()
    ids = lambda p, v: {c["id"] for c, _ in db.match(p, v)[1]}  # noqa: E731
    assert "CVE-2021-41773" in ids("apache", "2.4.49")
    assert "CVE-2021-41773" not in ids("apache", "2.4.41")
    assert not {"CVE-2021-41773", "CVE-2021-42013"} & ids("apache", "2.4.51")
    assert "CVE-2011-2523" in ids("vsftpd", "2.3.4") and "CVE-2011-2523" not in ids("vsftpd", "3.0.3")
    assert "CVE-2024-6387" in ids("openssh", "8.9p1") and "CVE-2024-6387" not in ids("openssh", "9.8p1")
    assert not ids("jquery", "3.6.0") & {"CVE-2020-11022", "CVE-2020-11023"}
    for c in db.data["cves"]:  # every shipped record is bounded
        for ranges in c["affects"].values():
            assert ranges and all(ranges), c["id"]


def test_cve_module_labels_and_skips(tmp_path, make_ctx, db):
    from scryer.modules.cve import CVEMatching
    path = tmp_path / "db.json"
    path.write_text(json.dumps(db.data), encoding="utf-8")
    mod = CVEMatching(make_ctx(cve={"database": str(path)}))
    host = HostResult("t", "192.0.2.10", alive=True, services=[
        Service(22, name="ssh", product="OpenSSH", version="8.9p1", banner="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"),
        Service(80, name="http", product="nginx", version="1.21.6"),         # fixed
    ])
    host.technologies.append(Technology("Drupal", "9", "cms", 80))         # imprecise, unknown to db anyway
    host.technologies.append(Technology("nginx", None, "server", 8080))    # no version
    asyncio.run(mod.run(host))
    assert [f.title for f in host.findings] == ["1 known CVE in OpenSSH 8.9p1"]
    f = host.findings[0]
    assert "potential (version-based, not confirmed exploitable)" in f.description
    assert f.severity.value == "high" and "backported" in f.description
    assert f.exploited is False
    ssh = next(e for e in host.extra["cve"] if e["port"] == 22)
    assert ssh["confidence"].startswith("low")


def nginx_db(tmp_path, make_ctx, **opts):
    from scryer.modules.cve import CVEMatching
    data = {"products": {"nginx": {"name": "nginx"}}, "cves": [
        {"id": "CVE-TEST-1", "cvss": {"score": 7.7, "vector": "V1"}, "description": "range bug", "url": "u1",
         "affects": {"nginx": [RANGE]}},
        {"id": "CVE-TEST-2", "cvss": {"score": 9.8}, "description": "exact bug", "url": "u2",
         "affects": {"nginx": [{"exact": "1.18.0"}]}},
        {"id": "CVE-TEST-4", "cvss": {"score": 5.3}, "description": "exploited bug", "url": "u4",
         "kev": True, "kev_date": "2024-03-04", "ransomware": True, "affects": {"nginx": [{"end_excl": "1.19.5"}]}},
    ]}
    path = tmp_path / "db.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return CVEMatching(make_ctx(cve={"database": str(path), **opts}))


def test_cve_module_one_finding_per_product(tmp_path, make_ctx):
    mod = nginx_db(tmp_path, make_ctx)
    host = HostResult("t", "192.0.2.10", alive=True, services=[Service(80, name="http", product="nginx", version="1.18.0")])
    asyncio.run(mod.run(host))
    (f,) = host.findings
    assert f.title == "3 known CVEs in nginx 1.18.0, 1 exploited in the wild"
    assert f.severity.value == "critical" and f.exploited is True and f.port == 80
    d = f.description
    assert d.index("CVE-TEST-4") < d.index("CVE-TEST-2") < d.index("CVE-TEST-1")   # exploited first, then CVSS
    assert "exploited in the wild" in d and "ransomware" in d
    assert f.remediation.startswith("Upgrade nginx to 1.20.1 or later")
    (entry,) = host.extra["cve"]
    assert [m["id"] for m in entry["matches"]] == ["CVE-TEST-4", "CVE-TEST-2", "CVE-TEST-1"]
    assert entry["matches"][0]["ransomware"] is True and entry["matches"][0]["kev_date"] == "2024-03-04"


def test_cve_module_min_cvss_drops_low_scores_from_the_issue(tmp_path, make_ctx):
    mod = nginx_db(tmp_path, make_ctx, min_cvss=7)
    host = HostResult("t", "192.0.2.10", alive=True, services=[Service(80, name="http", product="nginx", version="1.18.0")])
    asyncio.run(mod.run(host))
    (f,) = host.findings
    assert f.title == "2 known CVEs in nginx 1.18.0" and f.exploited is False


def test_findings_sort_exploited_first_then_severity():
    from scryer.models import Finding, Severity, finding_order
    fs = [Finding("crit", Severity.CRITICAL, "", "", "m", 22), Finding("low", Severity.LOW, "", "", "m", 80),
          Finding("kev", Severity.MEDIUM, "", "", "m", 443, exploited=True)]
    assert [f.title for f in sorted(fs, key=finding_order)] == ["kev", "crit", "low"]


@pytest.mark.parametrize("version,bound_key,bound", [
    ("1.18", "end_excl", "1.20.1"),      # coarser than boundary
    ("1.20", "end_incl", "1.20.0"),      # coarse value equal to an inclusive bound
    ("9.8", "end_excl", "9.8p1"),        # prefix of boundary
])
def test_coarse_versions_are_ambiguous(version, bound_key, bound):
    assert range_matches(version, {bound_key: bound}) is None
