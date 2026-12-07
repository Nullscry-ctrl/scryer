"""Report generation: valid JSON, well-formed HTML, and hostile data is escaped."""
from __future__ import annotations

import json
from html.parser import HTMLParser

import pytest

from scryer.config import ScanConfig
from scryer.models import Finding, HostResult, Service, Severity, Technology
from scryer.report import build_document, write_reports

XSS = '<script>alert("pwn")</script>'
VOID = {"meta", "br", "hr", "img", "input", "link", "col", "area", "base", "source", "wbr"}


class Checker(HTMLParser):
    def __init__(self):
        super().__init__()
        self.stack, self.errors, self.scripts = [], [], 0

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            self.scripts += 1
        if tag not in VOID:
            self.stack.append(tag)

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append(f"unexpected </{tag}>, open: {self.stack[-3:]}")
        else:
            self.stack.pop()


@pytest.fixture
def document(scope, scope_file):
    host = HostResult("example.com", "192.0.2.10", hostnames=["example.com"], alive=True, discovery_method="tcp/80",
                      services=[Service(80, name="http", product="nginx", version="1.18.0", banner=XSS)])
    host.findings = [Finding(f"Title {XSS}", Severity.HIGH, f"desc {XSS}", "fix it", "test", 80, evidence=XSS),
                     Finding("Info", Severity.INFO, "d", "r", "test", 80)]
    host.technologies = [Technology("nginx", "1.18.0", "server", 80, "header:server")]
    host.extra = {
        "web": {"80": {"url": "http://example.com/", "status": 200, "title": XSS, "tls": False, "redirects": [],
                       "technologies": [{"name": "nginx", "version": "1.18.0", "category": "server"}],
                       "security_headers": {"present": {}, "missing": ["content-security-policy"]}}},
        "content": {"80": {"base_url": "http://example.com:80", "requested": 2, "wildcard": False,
                           "paths": [{"path": "/x", "status": 200, "length": 5, "title": XSS}]}},
        "cve": [{"port": 80, "product": "nginx", "version": "1.18.0", "source": "banner", "status": "ok",
                 "confidence": "medium", "matches": [{"id": "CVE-2021-23017", "cvss": 7.7, "severity": "high",
                                                      "description": XSS, "affected": ">= 0.6.18, < 1.20.1",
                                                      "matched_range": ">= 0.6.18, < 1.20.1",
                                                      "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-23017"}]}],
    }
    down = HostResult("192.0.2.20", "192.0.2.20")
    run = {"started": "2026-01-01T00:00:00+00:00", "finished": "2026-01-01T00:00:05+00:00", "duration_s": 5.0,
           "hosts": [host, down]}
    cfg = ScanConfig(targets=["example.com"], scope_file=str(scope_file))
    return build_document(run, scope, cfg, [("8.8.8.8", "IP not in authorized scope")])


def test_json_report_is_valid(document, tmp_path):
    (path,) = write_reports(document, str(tmp_path), ["json"], "r")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["summary"] == {"hosts_total": 2, "hosts_up": 1, "open_ports": 1,
                               "findings": {"critical": 0, "high": 1, "medium": 0, "low": 0, "info": 1}}
    assert data["hosts"][0]["findings"][0]["severity"] == "high"         # enums serialized as strings
    assert data["refused_targets"] == [{"target": "8.8.8.8", "reason": "IP not in authorized scope"}]
    assert data["scope"]["engagement"] == "Test engagement"


def test_html_report_is_well_formed_and_escaped(document, tmp_path):
    (path,) = write_reports(document, str(tmp_path), ["html"], "r")
    html = path.read_text(encoding="utf-8")
    assert html.startswith("<!DOCTYPE html>")
    c = Checker()
    c.feed(html)
    c.close()
    assert c.errors == [] and c.stack == []
    assert c.scripts == 0, "attacker-controlled data must never become a <script> element"
    assert XSS not in html and "&lt;script&gt;" in html
    for needle in ("Test engagement", "CVE-2021-23017", "/x", "8.8.8.8", "192.0.2.20"):
        assert needle in html
    assert "Authorized by" in html and "Authorization window" in html  # a scope file carries both


def test_html_report_of_an_app_scan_has_no_empty_authorization_rows(tmp_path):
    from scryer.gui.session import ScanRequest, prepare
    p = prepare(ScanRequest(targets=["192.0.2.10"], engagement="Acme audit", output_dir=tmp_path))
    run = {"started": "2026-01-01T00:00:00+00:00", "finished": "2026-01-01T00:00:05+00:00", "duration_s": 5.0,
           "hosts": [HostResult("192.0.2.10", "192.0.2.10")]}
    (path,) = write_reports(build_document(run, p.scope, p.config, []), str(tmp_path), ["html"], "r")
    html = path.read_text(encoding="utf-8")
    assert "Acme audit" in html
    for row in ("Authorized by", "Authorization window", "<div>Client</div>"):
        assert row not in html


def test_html_report_marks_exploited_issues_and_caps_long_cve_lists(scope, scope_file, tmp_path):
    matches = [{"id": f"CVE-2020-{i:04d}", "cvss": 5.0, "severity": "medium", "description": "d", "affected": "< 2",
                "matched_range": "< 2", "url": "u", "kev": i == 59} for i in range(60)]
    host = HostResult("192.0.2.10", "192.0.2.10", alive=True)
    host.findings = [Finding("60 known CVEs in PHP 5.4.16, 1 exploited in the wild", Severity.MEDIUM, "d", "r",
                             "cve", 80, exploited=True)]
    host.extra = {"cve": [{"port": 80, "product": "PHP", "version": "5.4.16", "source": "banner", "status": "ok",
                           "confidence": "medium", "matches": matches}]}
    run = {"started": "2026-01-01T00:00:00+00:00", "finished": "2026-01-01T00:00:05+00:00", "duration_s": 5.0,
           "hosts": [host]}
    doc = build_document(run, scope, ScanConfig(targets=["192.0.2.10"], scope_file=str(scope_file)), [])
    (path,) = write_reports(doc, str(tmp_path), ["html"], "r")
    html = path.read_text(encoding="utf-8")
    assert "Exploited in the wild" in html
    assert html.count("CVE-2020-00") == 25 and "and 35 more" in html     # the JSON report keeps all 60
