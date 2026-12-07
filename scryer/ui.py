"""Console output: banner, leveled logging, result tables."""
from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from scryer import TAGLINE, __version__
from scryer.models import HostResult

BANNER = r"""
   _____
  / ___/ _____ _____ __  __ ___   _____
  \__ \ / ___// ___// / / // _ \ / ___/
 ___/ // /__ / /   / /_/ //  __// /
/____/ \___//_/    \__, / \___//_/
                  /____/
"""

SEV_STYLE = {"critical": "bold white on red", "high": "bold red", "medium": "yellow",
             "low": "cyan", "info": "dim"}


class Logger:
    def __init__(self, console: Console, verbose: bool = False):
        self.c, self.verbose = console, verbose

    def info(self, msg): self.c.print(f"[bold blue][*][/] {msg}")
    def ok(self, msg): self.c.print(f"[bold green][+][/] {msg}")
    def warn(self, msg): self.c.print(f"[bold yellow][!][/] {msg}")
    def error(self, msg): self.c.print(f"[bold red][-][/] {msg}")
    def found(self, msg):
        if self.verbose:
            self.c.print(f"    [green]→[/] {msg}")
    def debug(self, msg):
        if self.verbose:
            self.c.print(f"[dim][.] {msg}[/]")


def banner(console: Console) -> None:
    console.print(Text(BANNER, style="bold magenta"), highlight=False)
    console.print(f"  [bold]{TAGLINE}[/]  [dim]v{__version__} · authorized testing only[/]\n")


def scope_panel(console: Console, scope) -> None:
    s = scope.summary()
    lines = [
        f"[bold]Engagement:[/] {s['engagement']}",
        f"[bold]Client:[/]     {s['client']}",
        f"[bold]Authorized by:[/] {s['authorized_by']}" + (f"  [dim](ref {s['reference']})[/]" if s["reference"] else ""),
        f"[bold]Window:[/]     {s['valid_from'] or '—'} → {s['valid_until'] or '—'}",
        f"[bold]Domains:[/]    {', '.join(s['domains']) or '—'}",
        f"[bold]IPs:[/]        {', '.join(s['ips']) or '—'}",
    ]
    console.print(Panel("\n".join(lines), title="Authorized Scope", border_style="green"))


def results_table(console: Console, hosts: list[HostResult]) -> None:
    for h in hosts:
        name = f"{h.ip}" + (f" ({', '.join(h.hostnames)})" if h.hostnames else "")
        if not h.alive:
            console.print(f"[dim]■ {name} — down / no response[/]")
            continue
        console.print(f"\n[bold green]■ {name}[/] [dim]up via {h.discovery_method}[/]")
        if h.services:
            t = Table(show_header=True, header_style="bold", box=None, pad_edge=False)
            for col in ("PORT", "STATE", "SERVICE", "VERSION"):
                t.add_column(col)
            for s in h.services:
                ver = " ".join(x for x in (s.product, s.version) if x) or ""
                t.add_row(f"{s.port}/{s.protocol}", "[green]open[/]",
                          s.name + (" [dim](tls)[/]" if s.tls and "s" != s.name[-1:] else ""), ver)
            console.print(t)
        else:
            console.print("  [dim]no open ports in scanned range[/]")
        for f in h.findings:
            if f.severity.value == "info":
                continue
            st = SEV_STYLE[f.severity.value]
            console.print(f"  [{st}]{f.severity.value.upper():>8}[/] {f.title}" + (f" [dim]:{f.port}[/]" if f.port else ""))
        for e in h.errors:
            console.print(f"  [red]error:[/] {e}")
