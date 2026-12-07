"""Command-line interface.

    python -m scryer scan -c config.yaml [--yes] [-v]
    python -m scryer validate -c config.yaml     # scope check only, sends no packets
    python -m scryer modules                     # list registered modules
"""
from __future__ import annotations

import argparse
import sys
from datetime import datetime

from rich.console import Console

from scryer.compat import IS_WINDOWS, clamp_concurrency, current_user, run_async, setup_console
from scryer.config import ConfigError, ScanConfig, parse_ports
from scryer.engine import Engine
from scryer.modules import REGISTRY
from scryer.report import build_document, write_reports
from scryer.scope import Scope, ScopeError, log_authorization
from scryer.ui import Logger, banner, results_table, scope_panel

EXIT_OK, EXIT_CONFIG, EXIT_SCOPE, EXIT_ABORT = 0, 2, 3, 130


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="scryer", description="Scryer – See everything. Scryer.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("-c", "--config", required=True, help="YAML scan config")
        sp.add_argument("-s", "--scope", help="override scope file from config")
        sp.add_argument("-t", "--target", action="append", help="override targets (repeatable)")
        sp.add_argument("--no-color", action="store_true")

    sc = sub.add_parser("scan", help="run a scan")
    common(sc)
    sc.add_argument("-p", "--ports", help="e.g. 'top', '22,80,8000-8100', 'all'")
    sc.add_argument("--rate", type=float, help="max new connections/second")
    sc.add_argument("--threads", type=int, help="max concurrent connections")
    sc.add_argument("--timeout", type=float, help="connect timeout (s)")
    sc.add_argument("-o", "--output", help="report output directory")
    sc.add_argument("--operator", default=None, help="operator name for the authorization log")
    sc.add_argument("-y", "--yes", action="store_true", help="confirm authorization non-interactively")
    sc.add_argument("-v", "--verbose", action="store_true")

    common(sub.add_parser("validate", help="check targets against scope (no network traffic to targets)"))
    sub.add_parser("modules", help="list available modules")
    sub.add_parser("gui", help="open the Scryer desktop app (the same window as Scryer.exe)")
    cu = sub.add_parser("cve-update", help="download every known CVE for the products Scryer detects (NVD) and "
                        "CISA's exploited-in-the-wild list; set NVD_API_KEY to make it faster")
    cu.add_argument("--product", nargs="+", metavar="KEY", help="only these products (see cve-lookup --products)")
    cu.add_argument("--db", help="dataset path (default: your user data folder)")
    cl = sub.add_parser("cve-lookup", help="check a product/version against the offline CVE dataset")
    cl.add_argument("product", nargs="?")
    cl.add_argument("version", nargs="?")
    cl.add_argument("--products", action="store_true", help="list supported product keys")
    cl.add_argument("--db", help="dataset path (default: built-in)")
    return p


def _load(args, log):
    cfg = ScanConfig.load(args.config)
    if args.scope:
        cfg.scope_file = args.scope
    if args.target:
        cfg.targets = args.target
    for attr, key in (("ports", "ports"), ("rate", "rate_limit"), ("threads", "threads"),
                      ("timeout", "timeout"), ("output", "output_dir")):
        v = getattr(args, attr, None)
        if v is not None:
            setattr(cfg, key, parse_ports(v) if attr == "ports" else v)
    if not cfg.targets:
        raise ConfigError("No targets defined (config 'targets' or --target).")
    scope = Scope.load(cfg.scope_file)
    scope.check_window()
    return cfg, scope


def _resolve(cfg, scope, log):
    allowed, refused = scope.resolve_targets(cfg.targets)
    for t, reason in refused:
        log.warn(f"REFUSED [bold]{t}[/]: {reason}")
    return allowed, refused


def _confirm(args, scope, console, log) -> bool:
    if args.yes:
        return True
    if not sys.stdin.isatty():
        log.error("Non-interactive session: pass --yes to confirm authorization.")
        return False
    console.print("[bold yellow]You must have written authorization to test every target above.[/]")
    return console.input("Type [bold]AUTHORIZED[/] to confirm and start: ").strip() == "AUTHORIZED"


def _cve_cmd(args, console, log) -> int:
    from scryer import cvedb
    if args.cmd == "cve-update":
        log.info("Downloading vulnerability data from NVD and CISA (no traffic to any target). Without "
                 "NVD_API_KEY this takes 10 to 20 minutes...")
        try:
            path = cvedb.update_database(args.db, args.product, log=console.print)
        except cvedb.UpdateError as e:
            log.error(str(e))
            return EXIT_CONFIG
        log.ok(f"CVE dataset written: {path}")
        return EXIT_OK
    if args.products or not (args.product and args.version):
        for k, p in cvedb.PRODUCTS.items():
            console.print(f"  [bold]{k:<14}[/] {p['name']}  [dim]aliases: {', '.join(p['aliases'])}[/]")
        return EXIT_OK
    db = cvedb.CVEDatabase.load(args.db)
    status, hits = db.match(args.product, args.version)
    log.info(f"{args.product} {args.version}: status={status}, {len(hits)} potential match(es)")
    for cve, ranges in hits:
        exploited = " [red]exploited in the wild[/]" if cve.get("kev") else ""
        console.print(f"  [bold]{cve['id']}[/] CVSS {cve['cvss'].get('score')}{exploited}  affected: "
                      f"{'; '.join(cvedb.describe_range(r) for r in ranges)}")
    return EXIT_OK


def _open_app() -> int:
    from scryer import gui
    return gui.launch()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    # Double-clicking the Windows exe passes no arguments: open the app instead of printing usage.
    if not argv and IS_WINDOWS and getattr(sys, "frozen", False):
        return _open_app()
    setup_console()
    args = build_parser().parse_args(argv)
    if args.cmd == "gui":
        return _open_app()
    console = Console(no_color=getattr(args, "no_color", False), highlight=False)
    log = Logger(console, verbose=getattr(args, "verbose", False))
    banner(console)

    if args.cmd == "modules":
        for name, cls in REGISTRY.items():
            console.print(f"  [bold]{name:<12}[/] {cls.description}")
        return EXIT_OK

    if args.cmd in ("cve-update", "cve-lookup"):
        return _cve_cmd(args, console, log)

    try:
        cfg, scope = _load(args, log)
    except (ConfigError, ScopeError, ValueError) as e:
        log.error(str(e))
        return EXIT_CONFIG
    scope_panel(console, scope)

    allowed, refused = _resolve(cfg, scope, log)
    if args.cmd == "validate":
        for rt in allowed:
            log.ok(f"in scope: {rt.target} -> {rt.ip}")
        log.info(f"{len(allowed)} in scope, {len(refused)} refused.")
        return EXIT_OK if allowed else EXIT_SCOPE
    if not allowed:
        log.error("No in-scope targets. Nothing will be scanned.")
        return EXIT_SCOPE

    if clamp_concurrency(cfg.threads) != cfg.threads:
        log.warn(f"Windows select() limit: concurrency reduced from {cfg.threads} to {clamp_concurrency(cfg.threads)}")
        cfg.threads = clamp_concurrency(cfg.threads)
    log.info(f"{len(allowed)} host(s) in scope · {len(cfg.ports)} ports · "
             f"{cfg.rate_limit:g} conn/s · {cfg.threads} concurrent · timeout {cfg.timeout}s")
    if not _confirm(args, scope, console, log):
        log.error("Authorization not confirmed. Aborting.")
        return EXIT_ABORT
    operator = args.operator or current_user()
    rec = log_authorization(scope, operator, [f"{r.target}->{r.ip}" for r in allowed])
    log.ok(f"Authorization confirmed by [bold]{operator}[/] at {rec['timestamp']} (logged to logs/authorization.log)")

    try:
        engine = Engine(cfg, scope, log, console)
        run = run_async(engine.run(allowed))
    except KeyboardInterrupt:
        log.error("Interrupted by user.")
        return EXIT_ABORT
    except ValueError as e:
        log.error(str(e))
        return EXIT_CONFIG

    results_table(console, run["hosts"])
    doc = build_document(run, scope, cfg, refused)
    stem = f"scryer_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    paths = write_reports(doc, cfg.output_dir, cfg.report_formats, stem)
    s = doc["summary"]
    console.print()
    log.ok(f"Done in {run['duration_s']}s · {s['hosts_up']}/{s['hosts_total']} up · {s['open_ports']} open ports · "
           + " ".join(f"{k}={v}" for k, v in s["findings"].items() if v))
    for p in paths:
        log.ok(f"Report: {p}")
    return EXIT_OK
