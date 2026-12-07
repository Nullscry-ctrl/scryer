"""Report writers. Add a format by registering a function in REPORTERS."""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from scryer import TAGLINE, __version__
from scryer.models import Severity

TEMPLATES = Path(__file__).parent / "templates"
SEVERITIES = [s.value for s in sorted(Severity, key=lambda s: -s.rank)]


def build_document(run: dict, scope, config, refused) -> dict:
    hosts = [h.to_dict() for h in run["hosts"]]
    counts = Counter(f["severity"] for h in hosts for f in h["findings"])
    return {
        "tool": {"name": "Scryer", "version": __version__, "tagline": TAGLINE},
        "scan": {k: run[k] for k in ("started", "finished", "duration_s")} | {
            "ports_scanned": len(config.ports), "rate_limit": config.rate_limit,
            "threads": config.threads, "modules": config.modules},
        "scope": scope.summary(),
        "refused_targets": [{"target": t, "reason": r} for t, r in refused],
        "summary": {
            "hosts_total": len(hosts),
            "hosts_up": sum(h["alive"] for h in hosts),
            "open_ports": sum(len(h["services"]) for h in hosts),
            "findings": {s: counts.get(s, 0) for s in SEVERITIES},
        },
        "hosts": hosts,
    }


def write_json(doc: dict, path: Path) -> Path:
    path.write_text(json.dumps(doc, indent=2, default=str), encoding="utf-8")
    return path


def write_html(doc: dict, path: Path) -> Path:
    # Always escape: banners, titles and CVE text are attacker-influenced. (select_autoescape(["html"])
    # silently disabled escaping because the template is named *.html.j2.)
    env = Environment(loader=FileSystemLoader(TEMPLATES), autoescape=True)
    path.write_text(env.get_template("report.html.j2").render(doc=doc, severities=SEVERITIES), encoding="utf-8")
    return path


REPORTERS = {"json": write_json, "html": write_html}


def write_reports(doc: dict, out_dir: str, formats: list[str], stem: str) -> list[Path]:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    return [REPORTERS[f](doc, d / f"{stem}.{f}") for f in formats if f in REPORTERS]
