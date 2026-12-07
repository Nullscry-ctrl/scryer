"""Scan session behind the desktop app: form values -> scope + config -> scan -> reports.

No UI code here. A ScanJob runs on a worker thread and reports through a queue of events:
  ("log", level, text)   level: info | ok | warn | error | found | debug
  ("done", ScanResult)   reports written
  ("error", message)     nothing (more) was scanned; message is meant for the user
  ("stopped", None)      the user pressed Stop
"""
from __future__ import annotations

import asyncio
import io
import ipaddress
import json
import queue
import re
import threading
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

from rich.console import Console
from rich.errors import MarkupError
from rich.text import Text

from scryer.compat import clamp_concurrency, current_user, new_event_loop, user_documents_dir
from scryer.config import ConfigError, ScanConfig, parse_ports
from scryer.engine import Engine
from scryer.report import build_document, write_reports
from scryer.scope import ResolvedTarget, Scope, ScopeError

SPEEDS = {"gentle": (50.0, 50), "normal": (200.0, 100), "fast": (500.0, 300)}  # conn/s, concurrent connections
APP_SCOPE_SOURCE = "entered in the Scryer app"
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class RequestError(ValueError):
    """A problem with what was entered, worded for the person who entered it."""


def default_output_dir() -> Path:
    return user_documents_dir() / "Scryer"


@dataclass
class ScanRequest:
    targets: list[str]                   # raw entries; each may hold several targets
    engagement: str = ""                 # optional name shown on the report
    ports: str = "top"                   # "top" | "1-1024" | "all" | custom list/ranges
    speed: str = "normal"                # key of SPEEDS
    modules: list[str] | None = None     # None = the default pipeline
    scope_file: str | None = None        # enforce an existing scope file instead of the typed targets
    output_dir: Path = field(default_factory=default_output_dir)


@dataclass
class Prepared:
    config: ScanConfig
    scope: Scope
    allowed: list[ResolvedTarget]
    refused: list[tuple[str, str]]


@dataclass
class ScanResult:
    doc: dict
    report_paths: list[Path]


def _is_network(t: str) -> bool:
    try:
        ipaddress.ip_network(t, strict=False)
        return True
    except ValueError:
        return False


def clean_target(raw: str) -> str:
    """Reduce what people paste (URLs, mixed case, trailing dots) to an IP, network or hostname."""
    t = raw.strip()
    if "://" in t:
        t = urlsplit(t).hostname or ""
    return t.strip().rstrip(".").lower()


def split_targets(entries: list[str]) -> list[str]:
    return [clean_target(t) for entry in entries for t in re.split(r"[\s,;]+", entry) if t.strip()]


def _scope_from_targets(targets: list[str], req: ScanRequest) -> Scope:
    """Exactly the typed targets, with no date window, so a long scan can run past midnight."""
    networks = [ipaddress.ip_network(t, strict=False) for t in targets if _is_network(t)]
    domains = [t for t in targets if not _is_network(t)]
    return Scope(engagement=req.engagement.strip() or "Scryer scan", client="", authorized_by="", reference=None,
                 valid_from=None, valid_until=None, domains=domains, networks=networks, source=APP_SCOPE_SOURCE)


def log_scan(scope: Scope, operator: str, targets: list[str], log_dir: Path) -> dict:
    """Append a record of the scan (who ran it from this PC, when, against what) to <log_dir>/scans.log."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "event": "scan_started",
        "operator": operator,
        "targets": targets,
        "scope": scope.summary(),
    }
    log_dir.mkdir(parents=True, exist_ok=True)
    with open(log_dir / "scans.log", "a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")
    return record


def prepare(req: ScanRequest, today: date | None = None) -> Prepared:
    """Validate the form and build the scope, config and resolved targets. Raises RequestError."""
    today = today or date.today()
    targets = split_targets(req.targets)
    if not targets:
        raise RequestError("Enter at least one target: an IP address, a network like 192.168.1.0/24, or a domain.")
    for t in targets:
        if not (_is_network(t) or _HOSTNAME.match(t)):
            raise RequestError(f"'{t}' is not an IP address, network or domain name.")

    if req.scope_file:
        try:
            scope = Scope.load(req.scope_file)
            scope.check_window(today)
        except ScopeError as e:
            raise RequestError(str(e)) from e
    else:
        scope = _scope_from_targets(targets, req)

    try:
        ports = parse_ports(req.ports)
    except ConfigError as e:
        raise RequestError(f"Ports: {e}") from e
    except ValueError as e:
        raise RequestError(f"Ports: '{req.ports.strip()}' isn't a valid port list. "
                           "Use numbers and ranges like 22,80,8000-8100.") from e
    if not ports:
        raise RequestError("Ports: enter at least one port, for example 22,80,443.")
    rate, threads = SPEEDS[req.speed]
    extra = {"modules": list(req.modules)} if req.modules else {}
    config = ScanConfig(targets=targets, scope_file=scope.source, ports=ports, rate_limit=rate,
                        threads=clamp_concurrency(threads), output_dir=str(Path(req.output_dir) / "reports"), **extra)
    allowed, refused = scope.resolve_targets(targets)
    return Prepared(config, scope, allowed, refused)


class QueueLog:
    """Logger interface the engine and modules expect, delivering plain text to the window."""

    def __init__(self, events: queue.Queue):
        self.events = events

    def _put(self, level: str, msg) -> None:
        try:
            text = Text.from_markup(str(msg)).plain
        except MarkupError:
            text = str(msg)
        self.events.put(("log", level, text))

    def info(self, msg): self._put("info", msg)
    def ok(self, msg): self._put("ok", msg)
    def warn(self, msg): self._put("warn", msg)
    def error(self, msg): self._put("error", msg)
    def found(self, msg): self._put("found", msg)
    def debug(self, msg): self._put("debug", msg)


class ScanJob:
    """One scan from the app. Call run() on a worker thread; stop() from any thread."""

    def __init__(self, req: ScanRequest, events: queue.Queue, today: date | None = None):
        self.req, self.events, self.today = req, events, today
        self.log = QueueLog(events)
        self._lock = threading.Lock()
        self._loop: asyncio.AbstractEventLoop | None = None
        self._task: asyncio.Task | None = None
        self._stop = False

    def stop(self) -> None:
        with self._lock:
            self._stop = True
            if self._loop is not None and self._task is not None:
                self._loop.call_soon_threadsafe(self._task.cancel)

    def run(self) -> None:
        try:
            self.events.put(self._run())
        except Exception as e:  # never leave the window waiting
            self.events.put(("error", f"Unexpected error: {type(e).__name__}: {e}"))

    def _run(self) -> tuple:
        try:
            p = prepare(self.req, self.today)
        except RequestError as e:
            return ("error", str(e))
        for target, reason in p.refused:
            self.log.warn(f"Refused {target}: {reason}")
        if not p.allowed:
            return ("error", "None of the targets are in scope, so nothing was scanned.")

        operator = current_user()
        rec = log_scan(p.scope, operator, [f"{r.target}->{r.ip}" for r in p.allowed],
                       log_dir=Path(self.req.output_dir) / "logs")
        self.log.ok(f"Scan started by {operator} at {rec['timestamp']}")
        self.log.info(f"{len(p.allowed)} host(s) · {len(p.config.ports)} ports · "
                      f"{p.config.rate_limit:g} connections/s · {p.config.threads} at once")
        engine = Engine(p.config, p.scope, self.log, Console(file=io.StringIO(), width=100))

        loop = new_event_loop()
        try:
            with self._lock:
                if self._stop:
                    return ("stopped", None)
                self._loop, self._task = loop, loop.create_task(engine.run(p.allowed))
            try:
                run = loop.run_until_complete(self._task)
            except asyncio.CancelledError:
                return ("stopped", None)
        finally:
            with self._lock:
                self._loop = self._task = None
            _close_loop(loop)

        doc = build_document(run, p.scope, p.config, p.refused)
        stem = f"scryer_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        return ("done", ScanResult(doc, write_reports(doc, p.config.output_dir, p.config.report_formats, stem)))


def _close_loop(loop: asyncio.AbstractEventLoop) -> None:
    """Cancel leftovers and close the loop, as asyncio.run does."""
    try:
        pending = asyncio.all_tasks(loop)
        for t in pending:
            t.cancel()
        if pending:
            loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
        loop.run_until_complete(loop.shutdown_asyncgens())
        loop.run_until_complete(loop.shutdown_default_executor())
    finally:
        loop.close()
