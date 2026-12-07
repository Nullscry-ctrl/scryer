"""The Scryer window: form -> ScanRequest, and scan events -> what the user sees."""
from __future__ import annotations

import pytest

tk = pytest.importorskip("tkinter")
pytest.importorskip("customtkinter")

from scryer.gui.session import ScanResult  # noqa: E402


@pytest.fixture
def app(capfd):
    from scryer.gui.app import ScryerApp
    # pytest's fd-level output capture makes Tcl's own file reads fail at random on Windows
    # ("couldn't read file .../init.tcl: No error"), so each window lives with capture suspended.
    with capfd.disabled():
        for attempt in range(3):  # Tcl's startup file reads still fail now and then under pytest on Windows
            try:
                window = ScryerApp()
                break
            except tk.TclError as e:
                if attempt == 2:  # no display (e.g. headless Linux CI)
                    pytest.skip(f"no display: {e}")
        window.withdraw()
        window.update()
        yield window
        window.update()
        window.destroy()


def label_texts(widget) -> list[str]:
    out = []
    for child in widget.winfo_children():
        try:
            out.append(str(child.cget("text")))
        except (tk.TclError, ValueError):
            pass
        out.extend(label_texts(child))
    return out


def fake_doc() -> dict:
    return {
        "scan": {"duration_s": 11.2},
        "summary": {"hosts_total": 1, "hosts_up": 1, "open_ports": 3,
                    "findings": {"critical": 0, "high": 0, "medium": 1, "low": 1, "info": 1}},
        "refused_targets": [],
        "hosts": [{
            "target": "127.0.0.1", "ip": "127.0.0.1", "hostnames": [], "alive": True,
            "discovery_method": "tcp/445 (syn-ack)", "errors": [],
            "services": [{"port": 135, "name": "msrpc", "product": None, "version": None, "tls": False},
                         {"port": 445, "name": "smb", "product": None, "version": None, "tls": False},
                         {"port": 8080, "name": "http", "product": "SimpleHTTP", "version": "0.6", "tls": False}],
            "findings": [
                {"title": "SMB exposed", "severity": "medium", "port": 445,
                 "description": "SMB is reachable.", "remediation": "Block 445 at the firewall."},
                {"title": "Unencrypted HTTP service", "severity": "low", "port": 8080,
                 "description": "Plain HTTP.", "remediation": "Use HTTPS."},
                {"title": "Info-only note", "severity": "info", "port": None,
                 "description": "x", "remediation": "y"},
            ],
        }],
    }


def test_form_becomes_a_scan_request(app):
    app.targets_box.insert("1.0", "192.0.2.10\nexample.com")
    app.engagement_entry.insert(0, "Acme internal audit")
    app.ports_choice.set("Standard")
    app.speed_choice.set("Gentle")
    app.module_checks["tls"].deselect()
    r = app.request_from_form()
    assert r.targets == ["192.0.2.10\nexample.com"]
    assert r.engagement == "Acme internal audit"
    assert r.ports == "1-1024" and r.speed == "gentle"
    assert "tls" not in r.modules and "portscan" in r.modules
    assert r.scope_file is None


def test_targets_alone_make_a_ready_scan(app, tmp_path):
    from scryer.gui.session import prepare
    app.targets_box.insert("1.0", "203.0.113.7")
    app.output_dir = tmp_path
    assert [t.ip for t in prepare(app.request_from_form()).allowed] == ["203.0.113.7"]


def test_custom_ports_are_read_from_the_ports_field(app):
    app.ports_choice.set("Custom")
    app.on_ports_choice("Custom")
    app.custom_ports_entry.insert(0, "22,8000-8100")
    assert app.request_from_form().ports == "22,8000-8100"


def test_a_form_problem_is_shown_and_scanning_can_start_again(app):
    app.set_running(True)
    app.handle_event(("error", "'bad_host!!' is not an IP address, network or domain name."))
    assert "'bad_host!!' is not an IP address" in app.status_label.cget("text")
    assert app.scan_button.cget("state") == "normal"


def test_scan_messages_appear_in_the_activity_log(app):
    app.handle_event(("log", "found", "127.0.0.1:445/tcp open (smb)"))
    assert "127.0.0.1:445/tcp open (smb)" in app.activity_box.get("1.0", "end")


def test_finished_scan_shows_summary_services_findings_and_report_buttons(app, tmp_path):
    html, js = tmp_path / "r.html", tmp_path / "r.json"
    html.write_text("<html></html>", encoding="utf-8")
    js.write_text("{}", encoding="utf-8")
    app.set_running(True)
    app.handle_event(("done", ScanResult(fake_doc(), [js, html])))
    assert app.report_button.cget("state") == "normal"
    texts = " | ".join(label_texts(app.results_frame))
    assert "2 issues on 1 host" in texts
    assert "1 of 1 hosts up, 3 open ports" in texts
    assert "1 medium" in texts and "1 low" in texts and "0 critical" not in texts
    assert "SMB exposed" in texts and "Block 445 at the firewall." in texts
    assert "SimpleHTTP 0.6" in texts
    assert "Info-only note" not in texts
    assert app.scan_button.cget("state") == "normal"


def test_a_clean_scan_says_no_issues_were_found(app):
    doc = fake_doc()
    doc["summary"]["findings"] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 1}
    doc["hosts"][0]["findings"] = [f for f in doc["hosts"][0]["findings"] if f["severity"] == "info"]
    app.handle_event(("done", ScanResult(doc, [])))
    texts = " | ".join(label_texts(app.results_frame))
    assert "No issues found on 1 host" in texts
    assert app.report_button.cget("state") == "disabled"


def test_a_running_scan_shows_its_latest_activity(app):
    app.set_running(True)
    app.handle_event(("log", "info", "Port scan: 127.0.0.1"))
    assert app.scan_activity_label.cget("text") == "Port scan: 127.0.0.1"
    app.handle_event(("stopped", None))
    assert app.scan_button.cget("state") == "normal"


def test_an_exploited_issue_shows_a_badge(app):
    doc = fake_doc()
    doc["hosts"][0]["findings"].insert(0, {
        "title": "3 known CVEs in nginx 1.18.0, 1 exploited in the wild", "severity": "critical", "port": 80,
        "description": "d", "remediation": "Upgrade nginx to 1.20.1 or later", "exploited": True})
    doc["summary"]["findings"]["critical"] = 1
    app.handle_event(("done", ScanResult(doc, [])))
    texts = label_texts(app.results_frame)  # a CTkLabel and its inner tk label both carry the text
    assert texts.count("Exploited") == texts.count("3 known CVEs in nginx 1.18.0, 1 exploited in the wild") > 0


def test_vulnerability_data_update_from_the_app(app, monkeypatch):
    import scryer.gui.app as gui_app
    started = []
    monkeypatch.setattr(gui_app.threading, "Thread", lambda target, daemon, name: started.append(name) or
                        type("T", (), {"start": lambda self: None})())
    assert app.data_label.cget("text")                       # what data the app has now
    app.start_update()
    assert started == ["scryer-update"] and app.update_button.cget("state") == "disabled"
    app.handle_event(("update-progress", "Downloading: 3 of 40 products"))
    assert app.data_label.cget("text") == "Downloading: 3 of 40 products"
    app.handle_event(("update-done", "9,412 CVEs, 1,203 exploited in the wild. Updated 7 Dec 2026."))
    assert app.data_label.cget("text") == "9,412 CVEs, 1,203 exploited in the wild. Updated 7 Dec 2026."
    assert app.update_button.cget("state") == "normal" and app.update_job is None


def test_a_failed_update_says_so_and_can_be_retried(app):
    app.update_job = object()
    app.update_button.configure(state="disabled")
    app.handle_event(("update-failed", "Couldn't download vulnerability data."))
    assert "Couldn't download" in app.status_label.cget("text")
    assert app.update_button.cget("state") == "normal" and app.update_job is None


def test_no_data_update_while_scanning(app):
    app.set_running(True)
    assert app.update_button.cget("state") == "disabled"
    app.handle_event(("stopped", None))
    assert app.update_button.cget("state") == "normal"


def test_exploited_issues_are_listed_first_in_the_app(app):
    doc = fake_doc()
    doc["hosts"][0]["findings"] = [
        {"title": "Critical, not exploited", "severity": "critical", "port": 22, "description": "d", "remediation": "r"},
        {"title": "Medium, exploited", "severity": "medium", "port": 80, "description": "d", "remediation": "r",
         "exploited": True}]
    doc["summary"]["findings"] = {"critical": 1, "high": 0, "medium": 1, "low": 0, "info": 0}
    app.handle_event(("done", ScanResult(doc, [])))
    texts = label_texts(app.results_frame)
    assert texts.index("Medium, exploited") < texts.index("Critical, not exploited")
