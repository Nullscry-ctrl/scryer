"""Scan session behind the Windows app: form values -> scope + config -> scan -> reports."""
from __future__ import annotations

import asyncio
import json
import queue
import textwrap
import threading
from datetime import date

import pytest

from scryer.config import TOP_PORTS
from scryer.gui.session import QueueLog, RequestError, ScanJob, ScanRequest, prepare

TODAY = date(2026, 12, 7)


def req(tmp_path, **kw):
    base = dict(targets=["192.0.2.10"], output_dir=tmp_path)
    base.update(kw)
    return ScanRequest(**base)


def drain(q: queue.Queue) -> list[tuple]:
    out = []
    while not q.empty():
        out.append(q.get_nowait())
    return out


def fake_network(monkeypatch, connect):
    from scryer.modules import discovery, portscan
    monkeypatch.setattr(discovery, "tcp_connect", connect)
    monkeypatch.setattr(portscan, "tcp_connect", connect)


def open_ports(*ports):
    async def connect(ip, port, timeout, **kw):
        return ("open" if port in ports else "closed"), None, None
    return connect


async def must_not_connect(*a, **k):
    raise AssertionError("a target was contacted")


# ---------------------------------------------------------------- form -> scope/config
def test_typed_targets_become_the_scope(tmp_path):
    p = prepare(req(tmp_path, targets=["192.0.2.10", "example.com", "198.51.100.0/30"]), today=TODAY)
    assert {t.ip for t in p.allowed} == {"192.0.2.10", "198.51.100.1", "198.51.100.2"}
    assert p.refused == []
    assert p.scope.ip_allowed("192.0.2.10") and not p.scope.ip_allowed("192.0.2.99")
    assert p.scope.domain_allowed("example.com") and not p.scope.domain_allowed("evil.org")


def test_targets_alone_are_enough_to_scan(tmp_path):
    p = prepare(ScanRequest(targets=["10.20.30.40, 172.16.5.9\n192.168.50.0/24"], output_dir=tmp_path), today=TODAY)
    assert len(p.allowed) == 2 + 254 and p.refused == []
    # no date window either, so a long scan can run past midnight
    assert p.scope.valid_from is None and p.scope.valid_until is None
    assert p.scope.engagement == "Scryer scan"


def test_the_engagement_name_goes_on_the_report(tmp_path):
    p = prepare(req(tmp_path, engagement=" Acme internal audit "), today=TODAY)
    assert p.scope.engagement == "Acme internal audit"


def test_targets_can_be_separated_by_commas_spaces_or_lines(tmp_path):
    p = prepare(req(tmp_path, targets=["192.0.2.10, 192.0.2.11\n192.0.2.12"]), today=TODAY)
    assert p.config.targets == ["192.0.2.10", "192.0.2.11", "192.0.2.12"]


@pytest.mark.parametrize("typed, expected", [
    ("https://www.example.com:8443/login?x=1", "www.example.com"),
    ("  EXAMPLE.com.  ", "example.com"),
    ("http://192.0.2.10/", "192.0.2.10"),
])
def test_pasted_urls_are_reduced_to_the_host(tmp_path, typed, expected):
    assert prepare(req(tmp_path, targets=[typed]), today=TODAY).config.targets == [expected]


@pytest.mark.parametrize("kw, message", [
    ({"targets": []}, "Enter at least one target"),
    ({"targets": ["   "]}, "Enter at least one target"),
    ({"targets": ["192.0.2.10 bad_host!!"]}, "bad_host!!"),
    ({"ports": "99999"}, "port"),
    ({"ports": "abc"}, "port"),
    ({"ports": "  "}, "at least one port"),
])
def test_incomplete_forms_are_refused_with_a_plain_message(tmp_path, kw, message):
    with pytest.raises(RequestError, match=message):
        prepare(req(tmp_path, **kw), today=TODAY)


@pytest.mark.parametrize("ports, count", [("top", len(TOP_PORTS)), ("1-1024", 1024), ("all", 65535), ("22, 80,443", 3)])
def test_port_choices(tmp_path, ports, count):
    assert len(prepare(req(tmp_path, ports=ports), today=TODAY).config.ports) == count


@pytest.mark.parametrize("speed, rate", [("gentle", 50), ("normal", 200), ("fast", 500)])
def test_speed_choices(tmp_path, speed, rate):
    assert prepare(req(tmp_path, speed=speed), today=TODAY).config.rate_limit == rate


def test_reports_go_to_the_chosen_output_folder(tmp_path):
    assert prepare(req(tmp_path), today=TODAY).config.output_dir == str(tmp_path / "reports")


def test_default_output_folder_is_scryer_in_documents():
    out = ScanRequest(targets=[]).output_dir
    assert out.name == "Scryer" and out.parent.is_absolute()


def test_an_existing_scope_file_is_enforced_instead_of_the_typed_targets(tmp_path, scope_file):
    p = prepare(req(tmp_path, targets=["192.0.2.10", "192.0.2.1", "203.0.113.5"], scope_file=str(scope_file)),
                today=TODAY)
    assert [t.ip for t in p.allowed] == ["192.0.2.10"]
    assert {t for t, _ in p.refused} == {"192.0.2.1", "203.0.113.5"}
    assert p.scope.authorized_by == "Tester"


def test_an_expired_scope_file_is_refused(tmp_path):
    f = tmp_path / "old.yaml"
    f.write_text(textwrap.dedent("""
        authorization: {engagement: Old, client: C, authorized_by: A, valid_from: 2020-01-01, valid_until: 2020-02-01}
        in_scope: {ips: [192.0.2.0/24]}
    """), encoding="utf-8")
    with pytest.raises(RequestError, match="expired"):
        prepare(req(tmp_path, scope_file=str(f)), today=TODAY)


def test_log_lines_reach_the_window_without_console_markup():
    q = queue.Queue()
    QueueLog(q).warn("[bold]REFUSED[/] 8.8.8.8")
    assert drain(q) == [("log", "warn", "REFUSED 8.8.8.8")]


# ---------------------------------------------------------------- running a scan
def test_scan_job_scans_writes_reports_and_a_scan_log(tmp_path, monkeypatch):
    fake_network(monkeypatch, open_ports(22, 80))
    events = queue.Queue()
    ScanJob(req(tmp_path, ports="22,80,443", modules=["discovery", "portscan", "findings"]), events, today=TODAY).run()
    evs = drain(events)
    assert evs[-1][0] == "done", evs
    result = evs[-1][1]
    assert result.doc["summary"]["open_ports"] == 2
    assert sorted(p.suffix for p in result.report_paths) == [".html", ".json"]
    assert all(p.is_file() and p.parent == tmp_path / "reports" for p in result.report_paths)
    record = json.loads((tmp_path / "logs" / "scans.log").read_text(encoding="utf-8").splitlines()[-1])
    assert record["event"] == "scan_started" and record["targets"] == ["192.0.2.10->192.0.2.10"]
    assert record["operator"] and record["timestamp"]
    assert any(e[0] == "log" and "22/tcp open" in e[2] for e in evs)


def test_scan_job_reports_form_problems_without_touching_anything(tmp_path, monkeypatch):
    fake_network(monkeypatch, must_not_connect)
    events = queue.Queue()
    ScanJob(req(tmp_path, targets=["bad_host!!"]), events, today=TODAY).run()
    kind, message = drain(events)[-1]
    assert kind == "error" and "bad_host!!" in message
    assert not (tmp_path / "logs").exists() and not (tmp_path / "reports").exists()


def test_scan_job_refuses_when_nothing_is_in_scope(tmp_path, monkeypatch, scope_file):
    fake_network(monkeypatch, must_not_connect)
    events = queue.Queue()
    ScanJob(req(tmp_path, targets=["8.8.8.8"], scope_file=str(scope_file)), events, today=TODAY).run()
    kind, message = drain(events)[-1]
    assert kind == "error" and "None of the targets" in message
    assert not (tmp_path / "logs").exists()


def test_stop_cancels_a_running_scan(tmp_path, monkeypatch):
    started = threading.Event()

    async def slow(ip, port, timeout, **kw):
        started.set()
        await asyncio.sleep(30)
        return "filtered", None, None
    fake_network(monkeypatch, slow)
    events = queue.Queue()
    job = ScanJob(req(tmp_path), events, today=TODAY)
    worker = threading.Thread(target=job.run)
    worker.start()
    assert started.wait(5)
    job.stop()
    worker.join(5)
    assert not worker.is_alive()
    assert drain(events)[-1][0] == "stopped"
    assert not (tmp_path / "reports").exists()


# ------------------------------------------------------------------ vulnerability data
def test_data_status_counts_cves_and_exploited(tmp_path):
    from scryer.gui.session import data_status
    db = tmp_path / "cves.json"
    db.write_text('{"generated":"2026-12-07T10:00:00+00:00","cves":[\n{"id":"CVE-1","kev":true},\n'
                  '{"id":"CVE-2","kev":false},\n{"id":"CVE-3","kev":false}\n]}\n', encoding="utf-8")
    assert data_status(db) == "3 CVEs, 1 exploited in the wild. Updated 7 Dec 2026."
    assert data_status(tmp_path / "missing.json") == "No vulnerability data yet."


def run_update_job(monkeypatch, tmp_path, fake):
    from scryer import cvedb
    from scryer.gui.session import UpdateJob
    monkeypatch.setattr(cvedb, "update_database", fake)
    events = queue.Queue()
    UpdateJob(events, path=tmp_path / "cves.json").run()
    out = []
    while not events.empty():
        out.append(events.get())
    return out


def test_update_job_reports_progress_and_the_new_data(monkeypatch, tmp_path):
    def fake(path, products=None, log=print):
        log("  [1/2] OpenSSH: 139 CVEs")
        path.write_text('{"generated":"2026-12-07T10:00:00+00:00","cves":[\n{"id":"CVE-1","kev":false}\n]}',
                        encoding="utf-8")
        return path
    events = run_update_job(monkeypatch, tmp_path, fake)
    assert ("log", "info", "[1/2] OpenSSH: 139 CVEs") in events
    assert ("update-progress", "Downloading: 1 of 2 products") in events
    assert events[-1] == ("update-done", "1 CVE, 0 exploited in the wild. Updated 7 Dec 2026.")


def test_update_job_reports_failure_in_plain_words(monkeypatch, tmp_path):
    from scryer import cvedb

    def fake(path, products=None, log=print):
        raise cvedb.UpdateError("could not download vulnerability data: OpenSSH: <urlopen error getaddrinfo failed>")
    events = run_update_job(monkeypatch, tmp_path, fake)
    kind, message = events[-1]
    assert kind == "update-failed"
    assert message == ("Couldn't download vulnerability data. Check the internet connection and try again; "
                       "the current data is still used.")
    assert any(e[0] == "log" and "getaddrinfo failed" in e[2] for e in events)
