<p align="center">
  <img src="assets/wpinspect.png" alt="wpinspect interactive console menu" width="900">
</p>

# wpinspect

Local WordPress security-audit CLI. **Use only on sites you own or have explicit written
permission to test.** Default detection mode is passive; aggressive probing requires
`--detection-mode aggressive`.

## Install

```bash
git clone https://github.com/ibcsz12/wpinspect.git
cd wpinspect
./install.sh
# make sure ~/.local/bin is in PATH, then:
wpinspect --version
```

`install.sh` creates an isolated venv in `~/.local/share/wpinspect/venv`, installs the
bundled wheel plus dependencies from PyPI (internet needed once) and links
`~/.local/bin/wpinspect`. Override locations with `WPINSPECT_HOME` / `WPINSPECT_BIN_DIR`
(or `PYTHON=/path/to/python3.11+`). Windows: `powershell -ExecutionPolicy Bypass -File install.ps1`.
Uninstall: `./uninstall.sh` (Linux/macOS).

Manual install from source:

```bash
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/wpinspect --version
```

The legacy `wpaudit` console alias and `WPAUDIT_*` environment variables still work.

## Quick start

```bash
wpinspect
wpinspect https://example.com
wpinspect https://example.com --format json -o report.json
wpinspect https://example.com --detection-mode mixed --threads 4 --throttle 200 --jitter 100
wpinspect https://example.com --online-vuln --format sarif -o report.sarif
wpinspect https://example.com --online-vuln --no-seebug --format json -o report.json
wpinspect https://example.com --diff prev.json --webhook https://hooks.slack.com/services/...
wpinspect https://example.com --no-progress
wpinspect https://example.com --detection-mode aggressive --wordlist-limit 200
```

Aggressive mode probes the bundled popular plugin/theme lists (500 plugins, 250 themes) by
default; `--wordlist-limit N` caps it (0 = unlimited), and `--wordlist-plugins` /
`--wordlist-themes` accept a custom wordlist file.

## Console progress and timing

- **No-argument interactive menu.** Running `wpinspect` with no arguments in a TTY shows a
  colored banner/logo and a redis-strike-style console menu: `0` set target, `1/2/3` run a
  passive/mixed/aggressive scan, `4` tune threads/throttle/jitter/timeout/retries/TLS/online-CVE,
  `5` quit. Arrow keys (`↑`/`↓` + Enter) or a direct digit select an item. Picking a scan asks
  for the target (if unset) and an optional JSON output path, streams wifite-style progress
  lines, prints the report, then returns to the menu; `q` exits.
  Flags still work exactly as before; in a non-TTY (pipe/CI) a bare `wpinspect` prints help.
- **Console progress (wifite-style).** While scanning, `wpinspect` streams plain log lines to
  stderr — `[0:00:12] [+] Sensitive paths started — 12 templates`, per-stage completion lines
  with elapsed time and details, `[!]` findings/vulnerabilities, `[~]` retries, `[x]` errors,
  and every 2 seconds a `[*]` status line with each running stage's `current/total`, percent,
  per-stage ETA, overall ETA and HTTP counters (requests, rate, cache, retries, timeouts,
  findings, vulns, errors). Nothing repaints the screen: it scrolls like a normal console log.
  `--no-progress` / `--quiet` silence it.
- **Timing breakdown.** The final console report (and the stderr summary) prints total time,
  HTTP wall time, limiter wait, retry sleep, request counters, max concurrency and time per
  stage; the numbers are also stored in `report.stats` (`request_wall_ms`, `limiter_wait_ms`,
  `retry_sleep_ms`, `timeouts`, `transport_errors`, `max_concurrency`, `stage_ms`).
- **Speed.** Independent stages after the `core` baseline (`wp_version`, `plugins`, `themes`,
  `users`, `findings`, `waf`) run concurrently under the shared `--threads` semaphore
  (default **8**), baseline requests and finders within a stage run in parallel, retry sleeps
  happen outside the semaphore, and the WAF check reuses the homepage already fetched by
  `core`. On `tuapsevesti.ru` a passive scan dropped from ~124 s to ~58 s with the same
  request count.

## What it does

1. **Core** — confirms WordPress, collects WAF signals (Cloudflare, Wordfence, Sucuri, ModSecurity, AWS WAF).
2. **Version** — core version from feeds, readme.html, meta generator, HTML comments, REST API, static-file MD5 fingerprints.
3. **Plugins / themes** — passive (HTML refs), mixed (targeted probes), aggressive (wordlist).
4. **Users** — REST `/wp-json/wp/v2/users`, oEmbed, author archives, feeds.
5. **Findings** — YAML path templates (backups, .git, .env, debug.log, db exports, xmlrpc, registration, ...).
6. **Vulnerabilities** — local YAML version rules, plus optional online lookups (OSV.dev, NVD, GitHub Advisories, Seebug, WPScan/Wordfence with `--api-token`).

Vulnerabilities are fully separated from enumeration: the vuln stage consumes a frozen
`ComponentInventory` and never requests the target site.

## Vulnerability sources

| Source | Auth | Notes |
|---|---|---|
| Local YAML templates | none | 32,066 bundled version-rule templates (32,065 from the OSV WordPress export + Contact Form 7 CVE-2020-35489): 29,958 plugin, 2,101 theme, 6 core; 32,318 version rules. `version_rules` with `constraint` / `fixed_in`; can issue an "affected" verdict. |
| OSV.dev, NVD, GitHub Advisories | none (optional NVD/GitHub tokens) | Enabled by `--online-vuln`; matched only with `fixed_in` / `introduced_in`. |
| Seebug (Knownsec) | none | Enabled by `--online-vuln` together with the free sources; disable with `--no-seebug`. Public search API (`https://www.seebug.org/api/search`, 30 req/min). The public response carries no version ranges, so hits are reported as **advisory candidates** (`matched_by: online:seebug:candidate`, confidence ≤ 0.35, SSV link, PoC flag) and never flip `vuln_verdict` to `assessed` on their own. SeeBug is also queried by CVE for existing CVE findings (≤ 10 per scan) to add the SSV reference and PoC note. |
| WPScan / Wordfence | `--api-token` | Requires a token; enables `--online-vuln` automatically. |

Online results are cached in the same SQLite cache (`vuln_cache`, 12 h TTL), so repeated
runs against the same components do not repeat provider calls. `report.vuln_providers`
lists which providers were used.

## Bundled vulnerability database and wordlists

- **Vulnerability templates**: 32,066 version-rule templates built from the public OSV
  WordPress ecosystem export (CVE IDs, CVSS v3 severity, ECOSYSTEM `fixed` /
  `last_affected` ranges converted to `>= intro, < fixed` or `<= last_affected`
  constraints) plus the hand-written Contact Form 7 CVE-2020-35489 template and 12
  sensitive-path templates. The OSV data ships as 65 YAML bundles under
  `src/wpaudit/data/templates/vulns/osv-*.yaml` with a compact runtime index
  (`osv-index.json.gz`); if the YAML bundles change, the loader validates the index
  against their sizes and falls back to parsing YAML directly. Built-in templates are
  cached per process and indexed by `(target, slug)`, so a cold scan load is ~1–2 s and
  warm matching is milliseconds. Regenerate with
  `python scripts/build_vuln_templates.py --download`.
- **Wordlists**: `data/wordlists/plugins.txt` contains 139,013 plugin slugs and
  `data/wordlists/themes.txt` contains 33,406 theme slugs, harvested from the
  WordPress.org plugins/themes APIs, the WordPress.org SVN directory index (includes
  closed/legacy slugs), and OSV-affected components. Regenerate with
  `python scripts/build_wordlists.py`. An aggressive scan probes the entire list; use
  `--wordlist-plugins FILE` / `--wordlist-themes FILE` for a smaller custom list.

## Detection modes

| Mode | Requests |
|---|---|
| `passive` (default) | Only pages a visitor fetches (homepage, feeds, readme, REST, robots, wp-login) plus known sensitive paths. |
| `mixed` | Adds targeted probes for already-observed components and oEmbed/author lookups. |
| `aggressive` | Adds wordlist probing for plugins/themes and author ID enumeration. |

## Configuration

CLI flags > environment (`WPINSPECT_*`, legacy `WPAUDIT_*`) > YAML config (`wpaudit.yaml` in cwd or `--config`) > defaults.

Example `wpaudit.yaml`:

```yaml
detection_mode: passive
threads: 8
throttle_ms: 200
jitter_ms: 100
timeout_s: 20
retries: 3
insecure: false       # true = skip TLS certificate verification (expired/self-signed)
rotate_ua: true
online_vuln: false
seebug: true          # used only when online_vuln is on
no_cache: false
format: console
log_level: info
```

Secrets (`--api-token`, `--nvd-api-key`, `--github-token`, `--telegram-token`, proxy credentials)
are masked in every log line.

Sites with an expired or self-signed certificate fail TLS verification by default; the
scan finishes quickly with `ConnectError` entries and prints a hint. Pass `--insecure`
(or `insecure: true`) to scan them anyway — traffic is still encrypted, the certificate
is just not verified. Repeated transport failures to the same host (or a certificate
error) trip a per-host breaker, so an unreachable host is reported once and the rest of
the scan short-circuits instead of waiting on every remaining URL. Sensitive-path
templates run concurrently under `--threads`, so a slow host costs roughly
`paths / threads` round-trips rather than one round-trip per path. HTTP timing
counters (`request_wall_ms`, `limiter_wait_ms`, `retry_sleep_ms`, `timeouts`,
`transport_errors`, `max_concurrency`, `stage_ms`) are stored in `report.stats`.

## Report formats and exit codes

- `--format console|json|sarif|csv|markdown`, `-o FILE` (defaults to stdout for non-console; console always renders to the terminal).
- Exit codes: `0` clean, `2` new high/critical items found by `--diff`, `1` scan/template error, `130` interrupted.
- `--diff prev.json` compares findings, vulnerabilities and component versions; new high/critical items also trigger the webhook when `--webhook` is set.

## YAML template format

```yaml
schema: 1
id: sensitive-dot-env
info:
  name: "Exposed .env file"
  author: bench
  severity: high
  description: "..."
  references: ["https://..."]
scope:
  target: path            # path | plugin | theme | core | user
  mode: passive           # passive | mixed | aggressive
  paths_file: config_backups.txt   # optional, bundled under data/
requests:
  - id: probe
    method: GET
    path: "{{path}}"      # {{base_url}}, {{slug}}, {{version}}, {{user_id}}, {{path}}
matchers:
  condition: and
  matchers:
    - type: status_code
      status: [200]
    - condition: or
      matchers:
        - type: word
          words: ["DB_NAME", "DB_PASSWORD"]
          condition: and
        - type: regex
          regex: ["(?m)^(DB|APP)_[A-Z_]+="]
    - type: header
      name: content-type
      regex: ["application/sql"]
    - type: content_length
      min: 10
      max: 65536
extractors:
  - name: version
    type: regex
    regex: "Stable tag: ([0-9.]+)"
version_rules:
  - constraint: "< 5.3.2"
    fixed_in: "5.3.2"
    severity: critical
vuln:
  cve: "CVE-2020-35489"
  cvss: 9.8
```

Matcher types: `status_code`, `word`, `regex`, `header`, `content_length`. Any matcher supports
`negative: true`, and matchers/groups nest with `condition: and|or`. Broken templates are
reported in `report.errors` and never stop the scan. A file may also contain a list of
templates or a `templates: [...]` bundle (used by the generated OSV files).

## Development

```bash
.venv/bin/pytest
.venv/bin/ruff check src tests
.venv/bin/mypy src
```


## License

MIT — see [LICENSE](LICENSE).
