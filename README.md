<p align="center"><img src="assets/scryer-logo.svg" width="140" alt="Scryer logo: an eye inside a dark orb"></p>

# Scryer
**See everything. Scryer.** — an async reconnaissance & enumeration framework for penetration testers.

> ⚠ Use Scryer only on systems you are allowed to test. It scans exactly the targets you give it (the CLI also
> enforces a scope file with exclusions) and keeps a timestamped log of every scan.

## Windows app
Download from [Releases](https://github.com/Nullscry-ctrl/scryer/releases). Each file is self-contained: no Python needed.

| File | What it is |
|---|---|
| `Scryer.exe` | The desktop app. Double-click it, enter IP addresses, ranges or domains, and press **Start scan** (or Ctrl+Enter). You get open ports, services and every issue with a fix, and the JSON and HTML reports are saved in `Documents\Scryer\reports` |
| `scryer-cli.exe` | The same scanner for terminals and scripts, for example `scryer-cli.exe scan -c config.yaml` |

The files aren't code-signed yet, so SmartScreen may warn the first time: choose **More info**, then **Run anyway**.

**Vulnerability data.** Scryer ships with every CVE that NVD lists for the 40 products it recognises (6,666 CVEs on
7 December 2026) and marks the ones in CISA's catalogue of vulnerabilities exploited in the wild. Each vulnerable
product shows up as one issue, such as "88 known CVEs in Apache HTTP Server 2.4.49, 3 exploited in the wild", and
exploited issues come first. To refresh the data, open **More options** and press **Update** under
**Vulnerability data**, or run `scryer cve-update`. It takes 10 to 20 minutes, or a couple with an
[NVD API key](https://nvd.nist.gov/developers/request-an-api-key) in the `NVD_API_KEY` environment variable.

From source, install the extra with `pip install ".[gui]"` and open the app with `scryer gui` (or `scryer-app`).

## Install
Requires **Python 3.10+** on Linux, macOS or Windows. No root/admin rights are needed: scans are unprivileged TCP connects.

**Linux / macOS**
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install .                      # installs the `scryer` command (add -e for development)
# reproducible environment with the exact tested versions:
# pip install -r requirements.txt && pip install --no-deps .
scryer --help
```

**Windows (PowerShell)**
```powershell
py -3 -m venv .venv
.venv\Scripts\Activate.ps1          # cmd.exe: .venv\Scripts\activate.bat
pip install .
scryer --help
```
If PowerShell blocks the activate script, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` once.

Without installing, you can also run `python -m scryer ...` from the project folder.

## Run
1. Copy and edit the scope file: `scope.example.yaml` → `scope.yaml` (engagement, authorizer, validity window, in-scope domains/IPs, exclusions).
2. Copy and edit the config: `config.example.yaml` → `config.yaml` (point `scope_file` at it, set targets/ports/rate/modules).
3. Run:
```bash
scryer validate -c config.yaml                 # check scope; sends nothing to targets
scryer scan -c config.yaml                     # prompts you to type AUTHORIZED
scryer scan -c config.yaml --yes -v            # non-interactive, verbose
scryer scan -c config.yaml -t 10.0.0.5 -p 22,80,8000-8100 --rate 50 --threads 20
scryer modules                                 # list pipeline modules
scryer cve-lookup nginx 1.18.0                 # query the offline CVE dataset
scryer cve-lookup --products                   # the 40 products it knows
scryer cve-update                              # download every CVE for them from NVD, plus CISA's exploited list
scryer cve-update --product nginx openssh      # only some products (NVD_API_KEY makes any update faster)
```
Paths in commands and YAML can use `/` on every OS. A relative `scope_file` is resolved against the current directory first, then against the config file's folder.

**Where things go**

| What | Location |
|---|---|
| Reports | `reports/scryer_<timestamp>.{json,html}`, relative to the current directory (`output.dir` in the config, or `-o`) |
| Authorization log | `logs/authorization.log` (JSON lines), relative to the current directory |
| Built-in wordlist and CVE dataset | inside the installed package (`scryer/data/`) |
| Desktop app reports and scan log | `Documents\Scryer\reports\` and `Documents\Scryer\logs\scans.log` (JSON lines: when, which Windows user, which targets) |
| Updated CVE dataset (`cve-update`) | Linux: `~/.local/share/scryer/cve/` · macOS: `~/Library/Application Support/Scryer/cve/` · Windows: `%LOCALAPPDATA%\Scryer\cve\`. It is used instead of the built-in dataset whenever it is newer |

**Platform notes**
- **Windows:** scans run on the selector event loop. Concurrency is capped at 450 connections because `select()` handles at most 512 sockets. Output is forced to UTF-8, so it works in any console.
- **macOS:** the default open-file limit is low (256). For `threads` above about 200, raise it first with `ulimit -n 4096`.
- **ICMP fallback:** host discovery calls the system `ping` with the right flags for each OS. If `ping` is missing, only TCP probing is used.

## Running tests
The test suite runs offline in a few seconds. Every socket, DNS lookup and HTTP call is mocked, and a test fails if anything touches the real network.
```bash
pip install -e ".[test]"      # or: pip install pytest
pytest                        # all tests
pytest tests/test_cve.py -v   # one area
```
| File | Covers |
|---|---|
| `tests/test_cve.py` | version comparison, range matching, and the cases that must not flag (out of range, past the fix, too imprecise, unknown); NVD parsing; one issue per product with exploited CVEs first; spot checks of the bundled dataset |
| `tests/test_cve_update.py` | the NVD and CISA updater: every result page read, CVEs shared by products stored once, exploited and ransomware marks, a failed product keeping its old data, a failed update leaving the file untouched |
| `tests/test_detection.py` | each product found from headers, pages and banners maps to the CVE data; look-alike pages detect nothing |
| `tests/test_scope.py` | allowed vs refused targets, exclusions, wildcards, CIDR expansion, authorization window, the engine re-checking scope, CLI refusal |
| `tests/test_http_modules.py` | off-host redirects never followed, redirect cap, security headers, content discovery guard against servers that answer every path, content checks, scope |
| `tests/test_report.py` | valid JSON, well-formed HTML, and attacker-controlled text escaped (no XSS) |
| `tests/test_gui_session.py` | the desktop app's scan flow without a window: typed targets become the scope, form errors, port and speed choices, stopping a scan, reports and scan log written |
| `tests/test_gui_app.py` | the window itself: form to scan request, results, exploited badge, data update, activity log (skipped where there is no display) |
| `tests/test_app_entry.py` | double-clicking the exe opens the app, while terminal commands keep working |

## Scope enforcement
- On the command line a scope file is **mandatory**. Targets are refused unless they match `in_scope` and not `exclude`.
- In the desktop app, the targets you enter are the scope: nothing else is contacted, and nothing is asked before the scan. To enforce a client's signed-off scope with exclusions, choose the scope file under **More options**.
- Domains: `example.com` matches exactly; `*.example.com` matches subdomains only.
- IPs/CIDRs: listed targets are expanded and each IP is checked separately (expansions over 65,536 addresses are refused).
- Scans are refused outside `valid_from`/`valid_until`. Scope is checked again before each host is scanned.

## Features
| Capability | Notes |
|---|---|
| Host discovery | Unprivileged TCP probe (SYN-ACK or RST = up), ICMP via system `ping` fallback; `host_discovery: false` treats every host as up |
| Port scan | asyncio TCP connect, `top` / ranges / `all` |
| Service/version detection | Banner grab + safe probes: SSH (OpenSSH, Dropbear), FTP (vsftpd, ProFTPD, FileZilla Server), SMTP, POP3/IMAP, HTTP(S)/TLS, MySQL/MariaDB, Redis, VNC, memcached, Telnet, WinRM |
| Web fingerprinting | For each HTTP(S) service: fetches `/`, follows only same-host redirects, and identifies the server, `X-Powered-By`, tech stack (from headers, cookies and HTML) and CMS (WordPress/Joomla/Drupal). Also recognises, with their version: OpenSSL, lighttpd, Squid, Varnish, IIS, Tomcat, Jenkins, Grafana, Elasticsearch, Kibana, Confluence, Jira, Webmin, CouchDB, Gitea and phpMyAdmin, plus GitLab and Exchange. Audits HSTS, CSP, X-Frame-Options, X-Content-Type-Options and Referrer-Policy. Results go in `host.technologies` and `host.extra.web` |
| Content discovery | Requests every path in a wordlist (built-in `scryer/data/wordlists/common.txt`, or `content.wordlist`) on each HTTP(S) service. Filters out servers that answer 200 for every path, records redirects but never follows them, and checks file contents before flagging .git, .env, backups/dumps, config, debug endpoints, directory listings, and admin/login and API paths. Results go in `host.extra.content` |
| TLS inspection | For each TLS service: certificate details (subject, issuer, SANs, validity dates, days until expiry, key, signature algorithm), self-signed/trust/hostname checks, supported versions from SSLv3 to TLS 1.3 (legacy versions tested with hand-built handshakes), and weak cipher groups (NULL, EXPORT, anonymous, RC4, DES, 3DES). Results go in `host.extra.tls` |
| CVE matching | Checks detected product versions (from banners and web fingerprinting) against an offline dataset (`scryer/data/cve/cves.json`) holding every NVD CVE for 40 products, with CISA's exploited-in-the-wild and ransomware marks. Affected-version ranges come straight from NVD's CPE data. A product needs a bounded range and at least a major.minor version to be flagged; unknown or partial versions are never flagged. Each vulnerable product, version and port becomes one finding, rated by its worst CVSS, naming the most important CVEs and the newest fixed version; findings with an exploited CVE are marked and listed first. Every match is labelled potential (version-based), and distro builds (e.g. "Ubuntu" in the banner) get low confidence because fixes may have been backported. GitLab and Exchange are detected but not matched: NVD can't be matched by the version they show. Results go in `host.extra.cve` |
| Rate limiting | Global token bucket (`rate_limit` conn/s) plus a concurrency cap (`threads`) |
| Findings | Each finding has a severity (critical→info) and a remediation note, grouped per host |
| Reports | JSON + HTML (dark theme), with a summary, per-host services, findings and refused targets |
| Resilience | Failures are isolated per module and per host and recorded in the report, so the scan continues |

## Architecture
```
scryer/
  cli.py          argparse CLI (scan / validate / modules)
  config.py       YAML config + port parsing
  scope.py        scope loading, matching, target resolution, authorization log
  ratelimit.py    token bucket + semaphore
  engine.py       runs the module pipeline per host, isolating failures
  models.py       Service / Finding / HostResult / Severity
  ui.py           banner, logger, result tables (rich)
  compat.py       cross-platform helpers (event loop, console, data dirs, ping)
  cvedb.py        offline CVE dataset, strict version matching, NVD updater
  modules/        base.py (Module ABC, registry, tcp helpers), discovery, portscan, services, web, tls, content, cve, findings
  report/         JSON + HTML (Jinja2) writers; add formats to REPORTERS
  gui/            desktop app: session.py (scan flow, no UI), app.py (CustomTkinter window)
```
**Adding a module:** subclass `Module`, set `name`, implement `async run(self, host)`, decorate it with `@register`, then add its name to `modules:` in the config. Store extra data in `host.extra` and add findings to `host.findings`.

## Building the Windows exes
In the project's venv, after `pip install -r requirements.txt pyinstaller`:
```powershell
$common = '--noconfirm', '--onefile', '--icon', 'scryer/data/brand/scryer.ico', '--paths', '.',
          '--add-data', 'scryer/data:scryer/data', '--add-data', 'scryer/report/templates:scryer/report/templates',
          '--collect-data', 'customtkinter'
pyinstaller @common --windowed --name Scryer scryer/gui/__main__.py
pyinstaller @common --console --name scryer-cli scryer/__main__.py
```
Both files land in `dist\`.

## Roadmap
Next: scan history and comparing two scans · community checks in the Nuclei template format · recon (subdomains,
DNS, custom wordlists) · CI, a winget package and code signing.

## License
MIT. See [LICENSE](LICENSE). Use Scryer only against systems you are explicitly authorized to test.
