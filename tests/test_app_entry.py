"""How scryer decides between the desktop app and the terminal CLI."""
from __future__ import annotations

import sys

import pytest

from scryer import cli


@pytest.fixture
def opened(monkeypatch):
    calls = []
    monkeypatch.setattr("scryer.gui.launch", lambda: calls.append("app") or 0)
    return calls


def test_gui_command_opens_the_app(opened):
    assert cli.main(["gui"]) == 0
    assert opened == ["app"]


def test_double_clicked_windows_exe_opens_the_app(opened, monkeypatch):
    monkeypatch.setattr(cli, "IS_WINDOWS", True)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert cli.main([]) == 0
    assert opened == ["app"]


def test_no_arguments_in_a_terminal_still_prints_usage(opened, monkeypatch):
    monkeypatch.delattr(sys, "frozen", raising=False)
    with pytest.raises(SystemExit) as e:
        cli.main([])
    assert e.value.code == 2 and opened == []


def test_commands_still_run_in_the_frozen_exe(opened, monkeypatch, capsys):
    monkeypatch.setattr(cli, "IS_WINDOWS", True)
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    assert cli.main(["modules"]) == 0
    assert opened == [] and "portscan" in capsys.readouterr().out
