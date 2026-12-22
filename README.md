![Network Log Analyser — Security Log Analysis and Threat Detection Toolkit](assets/banner.svg)

# Network Log Analyser

A security log analysis and threat detection toolkit in Python, built by
[Aryan Gupta](https://github.com/aryangupta-au). It parses three common log
formats — Linux `auth.log`, Apache combined access logs and Windows-style
event log text exports — normalises every line into one event model, runs
ten detection rules over the result, and produces a terminal summary plus
JSON and standalone HTML reports. Version 2 adds a REST API, SQLite
storage, TOML/JSON configuration with an IP allowlist and per-rule
severity weights, five further detectors, and Docker/CI packaging —
still with zero third-party dependencies.

**Standard library only.** No dependencies to install, no network calls, and
the bundled sample data is fully synthetic (fictional users and RFC 5737
documentation IP addresses such as `203.0.113.45`).

## Features

- **Three parsers, one event model** — auth, Apache and Windows lines all
  become the same `Event` dataclass, so detectors never care which format a
  line came from. Format is auto-detected per file.
- **Ten detection rules** — brute-force logins, port-scan pattern,
  privilege escalation, suspicious web requests (scanner user-agents, path
  traversal, SQL injection and XSS fragments), off-hours logins, plus
  (v2) impossible travel, DNS tunnelling heuristics, rare user-agents,
  failed sudo bursts and account enumeration.
- **Severity scoring** — every finding scores 0–100 and buckets into
  low / medium / high / critical, with the raw log lines attached as
  evidence.
- **Summary statistics** — top source IPs, top IPs by failed logins,
  login success/failure counts, events by type and format, and an
  events-per-hour timeline.
- **Three outputs** — a readable terminal summary, a machine-readable JSON
  report, and a single self-contained HTML report (inline CSS, no
  JavaScript, no external assets; all log text is HTML-escaped).
- **Synthetic sample generator** — deterministic, seeded generation of a
  realistic attack scenario across all three formats, so the toolkit can be
  demonstrated and tested without real logs.
- **Tunable thresholds** — every rule's thresholds/windows and business
  hours are CLI flags and/or config-file values.
- **REST API** — `POST /analyze`, `GET /findings`, `GET /findings/{id}`,
  `GET /stats`, `GET /health`, implemented on the standard-library WSGI
  interface but structured like FastAPI (routes, dataclass models,
  dependency injection), so swapping in FastAPI is mechanical.
- **SQLite storage** — events, findings and analysis runs persist in one
  file, shared between the CLI (`--db`) and the API, with severity/rule/
  IP/user filtering and retention cleanup.
- **Config file** — TOML or JSON (`config.example.toml`): thresholds,
  allowlisted source IPs/CIDRs, per-rule severity weights, storage and
  API settings, strictly validated so typos fail loudly.
- **Docker + CI** — a non-root `Dockerfile`, a localhost-only
  `docker-compose.yml` with a persistent volume and healthcheck, and a
  GitHub Actions matrix (Python 3.10–3.13) running compile checks and
  the full suite.
- **156 unit tests** covering every parser, every detector, report
  generation, the sample generator, the CLI, storage, config and API.

## Architecture

![Architecture diagram: log sources flow into parsers, a normalised event model, detection rules, and terminal, JSON and HTML reports](assets/architecture.svg)

```text
sample_logs/ or your logs                config.toml / config.json
  auth.log ──────┐                              │  thresholds, allowlist,
  access.log ────┼─► parsers.py ─► normalised   │  severity weights
  windows.log ───┘   (auto-detect)  Event list  ▼
                                  (models.py)   config.py ─► AppConfig
                                       │                     │
                                       ▼                     ▼
                          detectors.py + detectors_extra.py ─► Findings
                                       │              (10 rules, scored)
              ┌────────────────────────┼────────────────────────┐
              ▼                        ▼                        ▼
        report.py                storage.py                 api.py
     terminal / JSON / HTML    SQLite: runs, events,    REST API (WSGI,
                               findings + retention     FastAPI-shaped)
  sample_data.py ─► generates the synthetic sample_logs/
  cli.py ─────────► analyze · generate-sample · report · serve · findings
```

| Module | Responsibility |
| --- | --- |
| `analyzer/models.py` | `Event` and `Finding` dataclasses, severity buckets |
| `analyzer/parsers.py` | The three format parsers plus format auto-detection |
| `analyzer/detectors.py` | Five core detection rules, `DetectorConfig`, allowlist/weights |
| `analyzer/detectors_extra.py` | Five v2 rules: impossible travel, DNS tunnelling, rare user-agent, failed sudo burst, account enumeration |
| `analyzer/report.py` | Summary statistics, JSON and standalone HTML reports |
| `analyzer/config.py` | TOML/JSON config loading, validation, env overrides |
| `analyzer/storage.py` | SQLite runs/events/findings, filtered queries, retention |
| `analyzer/api.py` | REST API on stdlib WSGI, structured like FastAPI |
| `analyzer/sample_data.py` | Seeded synthetic log generator |
| `analyzer/cli.py` | `argparse` CLI: analyze, generate-sample, report, serve, findings |
| `main.py` | Convenience entry point (same as `python -m analyzer`) |

Design choices worth noting:

- **Detectors are pure functions** over the event list — no file I/O — which
  makes each rule trivial to unit-test with a handful of hand-built events.
- **Sliding windows, not calendar buckets** — a brute-force burst split
  across an hour boundary is still one burst.
- **Unknown lines are kept** as `event_type="other"` instead of being
  silently dropped, so event counts always reconcile with the input.
- **Log text is treated as hostile input** — evidence lines are escaped in
  the HTML report, because a crafted user-agent must not become stored XSS
  in the analyst's own report.

## Log formats

### Linux auth.log

Syslog or ISO-8601 timestamps; sshd password/publickey success and failure
(including invalid users), sudo commands, and session open/close lines.
Syslog timestamps omit the year — pass `--year` if analysing older logs.

```text
Dec 22 02:14:01 web01 sshd[2210]: Failed password for invalid user admin from 203.0.113.45 port 44001 ssh2
Dec 22 02:19:02 web01 sudo: admin : TTY=pts/2 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/cat /etc/shadow
```

### Apache combined access log

The standard combined format used by Apache and Nginx.

```text
203.0.113.45 - - [22/Dec/2026:02:04:10 +1100] "GET /.env HTTP/1.1" 404 231 "-" "sqlmap/1.8.4"
```

### Windows-style event log text

One `key=value` event per line, mirroring the fields from an Event Viewer /
`wevtutil` text export. Recognised EventIDs include 4624/4625 (logon
success/failure), 4672 (special privileges), 4720 (account created), 4732
(group membership added), 4740 (account locked), 4104 (PowerShell script
block) and 5156/5157 (network connection permitted/blocked, carrying
`DestIP`/`DestPort` for the port-scan rule).

```text
2026-12-22 03:02:05 EventID=4625 Source=Microsoft-Windows-Security-Auditing Account=administrator SourceIP=192.0.2.77 LogonType=3 Message=An account failed to log on
```

## Detection rules

| Rule | Trigger (defaults) | What it catches |
| --- | --- | --- |
| `brute_force` | ≥ 5 failed logins from one IP in 10 minutes | Password guessing; ≥ 4 targeted accounts is flagged as password spraying and scored higher |
| `port_scan` | ≥ 10 distinct destination ports from one IP in 10 minutes | Reconnaissance sweeping services, optionally across many destinations |
| `privilege_escalation` | Sudo to root / sensitive sudo commands; Windows 4672, 4720, 4732, 4740; **a successful login after ≥ 3 failures** from the same IP/account in 30 minutes | The guessing worked, persistence via new accounts/groups, reading `/etc/shadow`, shell escapes |
| `suspicious_web_request` | Scanner user-agents (sqlmap, nikto, nmap, hydra, …) or attack patterns in the path | Directory traversal (including `%2e%2e` encoding), `/etc/passwd`, `.env`/`.git` probes, SQL injection and XSS fragments, admin-panel probing |
| `off_hours_login` | Successful login outside 06:00–22:00 | Valid credentials used at unusual times; deep-night logins score higher |
| `impossible_travel` | Same account, distant source networks, ≤ 60 minutes apart | Shared/compromised credentials. **Approximate**: distance is inferred from IP network structure (different /8 or /16), with no GeoIP lookup — VPN/NAT changes can false-positive, and the finding says so |
| `dns_tunnelling` | ≥ 3 hostnames under one parent domain with a ≥ 40-character, high-entropy subdomain label | Data encoded into DNS names to bypass egress controls (iodine/dnscat shape) |
| `rare_user_agent` | User-agent seen once among ≥ 20 HTTP requests (scanners excluded — already covered above) | One-off scripted clients, forgotten automation, hand-rolled probing tools |
| `failed_sudo_burst` | ≥ 3 failed sudo attempts by one account in 10 minutes | Someone already logged in pushing at the privilege boundary; "not in sudoers" scores higher |
| `account_enumeration` | ≥ 5 distinct *non-existent* accounts from one IP in 30 minutes | Account discovery ahead of a targeted password attack, as opposed to guessing one password |

Severity is a 0–100 score per finding: a base score for the rule plus
points for volume (how far past the threshold, how many distinct ports,
how many prior failures), capped at 100. Buckets: **low** < 40,
**medium** 40–64, **high** 65–84, **critical** ≥ 85. The overall risk
score is driven by the worst finding, nudged up by the number of
high/critical findings. Findings are indicators for analyst review, not
proof of compromise — routine sudo, for example, is reported at medium
severity as an audit event.

## Setup

Requires Python 3.10 or newer. There is nothing to install.

```bash
git clone https://github.com/aryangupta-au/network-log-analyzer.git
cd network-log-analyzer
python3 -m analyzer --help
```

## Usage

### Analyse the bundled synthetic sample logs

```bash
python3 -m analyzer analyze sample_logs/auth.log sample_logs/access.log sample_logs/windows.log --year 2026
```

### Generate fresh synthetic samples

```bash
python3 -m analyzer generate-sample --output-dir sample_logs --seed 42
```

The same seed always produces the same files. Generated files are labelled
`# SYNTHETIC SAMPLE DATA` in their header.

### Produce JSON and HTML reports

```bash
python3 -m analyzer report sample_logs/auth.log sample_logs/access.log sample_logs/windows.log --year 2026 --output-dir reports
# writes reports/report.json and reports/report.html
```

### Useful options

```bash
# Only show serious findings, and save both reports in one run
python3 -m analyzer analyze sample_logs/*.log --year 2026 \
    --min-severity high --json reports/report.json --html reports/report.html

# Stricter brute-force rule, different business hours
python3 -m analyzer analyze /var/log/auth.log \
    --brute-threshold 3 --brute-window 5 \
    --business-start 8 --business-end 18

# Force a format instead of auto-detecting it
python3 -m analyzer analyze exported-events.txt --format windows
```

`python3 main.py ...` works identically to `python3 -m analyzer ...`.

> **Privacy note:** real log files contain usernames, IP addresses and
> operational detail. The `.gitignore` blocks committing `*.log` files
> (except the synthetic samples) and generated reports — keep it that way.

## Configuration

Copy `config.example.toml` (or `config.example.json` — same shape) to
`config.toml` and pass `--config config.toml`, or set
`ANALYZER_CONFIG`. Every key is optional; shown values are the
defaults. Unknown keys, bad CIDRs and out-of-range values are errors
that name the offending key, because a silently ignored typo in a
security tool's config is worse than a loud failure.

| Section | Keys | Purpose |
| --- | --- | --- |
| `[detectors]` | one key per threshold/window (see example) | Tune all ten rules and business hours |
| `[allowlist]` | `ips = ["192.168.1.0/24", ...]` | Suppress findings from your office range or authorised scanner |
| `[severity_weights]` | `brute_force = 1.2`, … (0–3) | Scale a rule's 0–100 score before severity bucketing |
| `[storage]` | `database_path`, `retention_days` | SQLite file; delete stored data older than N days on each write |
| `[api]` | `host`, `port`, `max_upload_bytes` | API bind address and upload cap (default 5 MiB) |

Precedence, lowest to highest: built-in defaults → config file →
environment (`ANALYZER_DB`, `ANALYZER_HOST`, `ANALYZER_PORT`) →
explicit CLI flags. `--allow-ip IP_OR_CIDR` (repeatable) adds to the
config allowlist for a single run. No secrets belong in the config
file — the toolkit has no credentials, and `config.toml`/`config.json`
are git-ignored because an allowlist describes real infrastructure.

```bash
python3 -m analyzer analyze sample_logs/*.log --year 2026 \
    --config config.toml --db analyser.db
python3 -m analyzer findings --db analyser.db --severity high --limit 20
```

## REST API

```bash
python3 -m analyzer serve --db analyser.db --port 8000
# or: ANALYZER_DB=analyser.db python3 -m analyzer.api --port 8000
```

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health` | Liveness probe: status, version, stored counts |
| `GET` | `/` | Service index: endpoints and rule list |
| `GET` | `/openapi.json` | Machine-readable endpoint description |
| `POST` | `/analyze` | Analyse uploaded log text, store it, return summary + findings (`201`) |
| `GET` | `/findings` | Stored findings, highest score first; filters: `severity`, `rule`, `ip`, `user`, `min_score`, `limit`, `offset` |
| `GET` | `/findings/{id}` | One stored finding with evidence and metadata |
| `GET` | `/stats` | Aggregate counts by severity, rule, format and type |

```bash
# Analyse the synthetic sample (labelled sample data, not real logs)
python3 - <<'EOF'
import json, pathlib, urllib.request
body = json.dumps({
    "log_text": pathlib.Path("sample_logs/auth.log").read_text(),
    "format": "auth", "year": 2026, "source": "synthetic sample",
}).encode()
request = urllib.request.Request(
    "http://127.0.0.1:8000/analyze", data=body,
    headers={"Content-Type": "application/json"})
print(urllib.request.urlopen(request).read().decode()[:400])
EOF

curl 'http://127.0.0.1:8000/findings?severity=critical&limit=5'
curl http://127.0.0.1:8000/stats
```

`POST /analyze` also accepts a raw `text/plain` body, with
`?format=auth&year=2026` in the query string. Errors are JSON
(`{"detail": "..."}`) with conventional status codes: `400` malformed
JSON, `404` unknown endpoint/finding, `405` wrong method, `413`
upload over `max_upload_bytes`, `415` unsupported media type, `422`
validation failures (unknown fields, bad format, undetectable log).

> **No authentication.** This is a single-operator analyst tool. The
> default bind is `127.0.0.1`; keep it there, or put a reverse proxy
> with auth and TLS in front. Findings contain raw log evidence, so
> responses are `Cache-Control: no-store`.

### Why WSGI, and swapping in FastAPI

The API is deliberately structured like a FastAPI app — a route
table, dataclass request/response models (`AnalyzeRequest`,
`HealthResponse`, …), dependency-style injection of config and
storage — but the transport is the standard-library WSGI interface
(`wsgiref`), so it runs anywhere Python does with nothing to install.
To swap in FastAPI: `pip install ".[fastapi]"`, then re-declare the
same routes with `@app.get`/`@app.post`, turn the dataclasses into
Pydantic models (same fields), inject `Dependencies` via `Depends`,
and call the identical handler logic (parse → detect → store). Only
the transport glue in `analyzer/api.py` changes; parsers, detectors,
config and storage are untouched.

## Docker

```bash
docker compose up --build
curl http://127.0.0.1:8000/health
```

The image (`python:3.12-slim`, non-root user, no dependencies to
install) serves the API with the SQLite database on the
`network-log-analyser-data` volume at `/data`, so findings survive
container replacement. Compose publishes the port on **localhost
only**, drops all capabilities, runs read-only with a healthcheck,
and needs no secrets. To use your own config, uncomment the
`ANALYZER_CONFIG` environment line and the `config.toml` mount in
`docker-compose.yml`. Plain Docker works too:

```bash
docker build -t network-log-analyser .
docker run --rm -p 127.0.0.1:8000:8000 -v analyser-data:/data network-log-analyser
```

## Storage

`--db PATH` (or `storage.database_path` / `ANALYZER_DB`) stores every
run's events and findings in SQLite (`analysis_runs`, `events`,
`findings` tables, indexed by severity/rule/IP). The CLI and API
share the file, so CLI-stored findings are immediately queryable over
HTTP and vice versa. `retention_days` deletes runs/events/findings
older than the cutoff (by ingestion time) whenever new results are
stored. Stored rows contain raw log evidence — usernames, IPs,
commands — so `*.db` is git-ignored and backups deserve the same care
as the logs themselves.

## Example output

Running the analyser over the synthetic sample scenario (an SSH brute
force that succeeds, a web scanner, a Windows compromise and a port scan,
mixed into an ordinary office day) gives 177 events and 18 findings:

```text
========================================================================
Network Log Analyser -- summary
========================================================================
Events analysed : 177  (formats: {'apache': 75, 'auth': 52, 'windows': 50})
Time range      : 2026-12-22T01:47:00 .. 2026-12-22T17:50:00
Logins          : 14 succeeded, 36 failed
Unique IPs      : 13   Unique users: 11
Overall risk    : 100/100

Top source IPs:
  203.0.113.45       29 events
  192.168.1.21       20 events
  203.0.113.99       17 events
  ...

Timeline (events per hour):
  2026-12-22 01:00  ################### 17
  2026-12-22 02:00  #################################### 32
  2026-12-22 03:00  ######################## 21
  2026-12-22 08:00  ##################### 19
  ...

Findings: 18 (critical 5, high 7, medium 6, low 0)
  [CRITICAL 100/100] Brute-force login attempts from 203.0.113.45
             18 failed logins from 203.0.113.45 within 10 minutes,
             targeting accounts: admin, deploy, root, ubuntu.
             Multiple targeted accounts suggests password spraying.
  [CRITICAL 100/100] Successful login after 18 failures from 203.0.113.45
             Account admin logged in successfully from 203.0.113.45 after
             18 failed attempts in the preceding 30 minutes. Treat this
             account as potentially compromised until verified.
  [    HIGH  76/100] Possible port scan from 203.0.113.99
             203.0.113.99 touched 17 distinct destination ports across
             1 destination within 10 minutes (17 connection events).
  ...
```

### HTML report preview

![Preview of the standalone HTML report generated from the synthetic sample logs](assets/report-preview.svg)

The HTML report contains summary cards, severity badges, every finding
with its evidence lines, top-IP tables and an hourly timeline chart — in
one file with no external assets, so it can be emailed or archived as-is.
The JSON report carries the same summary and findings in structured form
for feeding into other tooling.

## Testing

```bash
python3 -m unittest discover -v
```

156 tests, organised by pipeline stage:

- `tests/test_parsers.py` — each format's line shapes, timestamp variants,
  malformed-line handling and format auto-detection.
- `tests/test_detectors.py` — the five core rules' triggers,
  below-threshold silence, window behaviour and scoring order.
- `tests/test_detectors_extra.py` — the five v2 rules, including the
  failed-sudo and invalid-user parser shapes they depend on, plus
  allowlist suppression and severity weights.
- `tests/test_report_and_cli.py` — summary statistics, JSON/HTML report
  structure, HTML escaping of attacker-controlled text, the sample
  generator, and CLI smoke tests.
- `tests/test_storage.py` — SQLite round-trips, every filter, stats,
  retention cleanup, persistence, and SQL-injection inertness.
- `tests/test_config.py` — TOML/JSON loading (including the Python 3.10
  fallback parser), strict validation, env overrides, and CLI
  `--config`/`--db`/`--allow-ip` wiring and precedence.
- `tests/test_api.py` — every endpoint through an in-process WSGI
  client: status codes, validation, upload cap, filters, allowlist.

A test also asserts the bundled sample scenario triggers **exactly the
five core rules**, so the demo data can never silently stop
demonstrating a detector — and the v2 rules stay quiet on ordinary
office traffic. CI (`.github/workflows/ci.yml`) runs byte-compilation
plus the full suite on Python 3.10–3.13 for every push and pull
request.

## Project structure

```text
network-log-analyzer/
├── analyzer/
│   ├── __init__.py        # public API
│   ├── __main__.py        # python -m analyzer
│   ├── models.py          # Event / Finding dataclasses
│   ├── parsers.py         # auth, Apache, Windows parsers
│   ├── detectors.py       # five core detection rules + allowlist/weights
│   ├── detectors_extra.py # five v2 detection rules
│   ├── report.py          # summary stats, JSON + HTML reports
│   ├── config.py          # TOML/JSON config, validation, env overrides
│   ├── storage.py         # SQLite runs/events/findings + retention
│   ├── api.py             # REST API (stdlib WSGI, FastAPI-shaped)
│   ├── sample_data.py     # synthetic sample generator
│   └── cli.py             # argparse CLI (5 subcommands)
├── sample_logs/           # synthetic auth.log, access.log, windows.log
├── tests/                 # 156 unit tests
├── assets/                # banner, architecture and report-preview SVGs
├── config.example.toml    # annotated example configuration
├── config.example.json    # same configuration as JSON
├── Dockerfile             # non-root API image, /data volume
├── docker-compose.yml     # localhost-only stack with healthcheck
├── .github/workflows/ci.yml
├── pyproject.toml         # packaging; zero runtime dependencies
├── main.py
└── README.md
```

## Limitations

- Batch analysis of whole files; there is no live tailing or streaming.
- Timestamps are treated as naive local time as written in the log (the
  Apache timezone offset is parsed but not converted), so mixing logs from
  hosts in different timezones needs care.
- The Windows format is a text-export model (`key=value` per line), not the
  binary `.evtx` format.
- Rules are deliberately explainable heuristics with configurable
  thresholds, not machine learning; per-user baselines are future work.
- Impossible travel is approximate (IP network structure, no GeoIP) and
  DNS tunnelling needs hostname-bearing fields in the input; both are
  triage signals, not proof.
- The API has no authentication and SQLite suits a single operator /
  small team; a multi-user deployment wants a reverse proxy with auth
  in front and, eventually, a client-server database.

## Roadmap

- [ ] Live tailing mode (`--follow`) with incremental detection
- [x] Allow-list / suppression for known scanners and admin hosts (config)
- [x] REST API + SQLite storage with retention (v2)
- [ ] GeoIP and reverse-DNS enrichment for external source IPs
      (would upgrade impossible travel from approximate to geographic)
- [ ] Additional formats: Nginx error log, AWS CloudTrail JSON, syslog RFC 5424
- [ ] Baseline mode: learn each user's usual hours and IPs, flag deviations
- [ ] Export findings in CEF/syslog format for SIEM ingestion

## What I learned

- **Normalise early.** Translating three formats into one `Event` model up
  front meant each detector was written once and automatically worked
  across Linux, web and Windows data — the "success after failures" rule
  catches both the SSH and the Windows compromise in the sample data with
  zero format-specific code.
- **Correlation beats single events.** A failed login is noise; eighteen
  failures followed by a success and a sudo read of `/etc/shadow` is an
  incident. The most valuable rule in the toolkit is the one that joins
  events together over a time window.
- **Sliding windows matter.** Counting failures per calendar hour misses
  bursts that straddle an hour boundary; a two-pointer sliding window is
  barely more code and catches them all.
- **Log data is attacker-controlled.** User-agents and paths end up in the
  HTML report, so escaping them is a security requirement, not polish —
  there is a unit test that tries to inject a `<script>` tag through a
  finding.
- **Config strictness is a security feature.** Rejecting unknown keys
  and bad CIDRs at load time means a typo'd allowlist fails loudly at
  startup instead of silently suppressing nothing — or everything.
- **A transport you can swap beats a framework you must install.**
  Keeping the API FastAPI-shaped on stdlib WSGI preserved the
  zero-dependency promise without painting the project into a corner.
- **Synthetic data makes security tooling testable.** A seeded generator
  with a scripted attack scenario gives deterministic tests, a safe demo,
  and a regression check that every rule still fires — without ever
  handling real logs.

## Licence

MIT — see the repository for details. Built as a portfolio project
demonstrating log parsing, detection engineering and reporting in
dependency-free Python.
