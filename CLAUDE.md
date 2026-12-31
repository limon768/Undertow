# UNDERTOW — architecture & design notes

Recon automation for authorized external pentest engagements: an 11-stage
pipeline (Stage 0 tool check + Stages 1–11) that enumerates subdomains, probes
alive hosts, applies a hard scope gate, discovers web surface/JS/parameters,
maps the attack surface, screenshots, enumerates cloud assets, runs service
checks, grades findings, and renders a self-contained HTML report. An optional
`verify/` suite then actively confirms exploitable vulnerabilities.

The CLI is `undertow` (`undertow.py`), v1.6.

## Repo layout

- `undertow.py` — CLI entrypoint. `--check-tools`/`--install` (Stage 0), and
  the pipeline runner (`run_pipeline` → `_run_checks_and_report` →
  `_grade_and_report`). A real run auto-creates the engagement folder under
  the dedicated engagements root, named `{client_name}_{YYYYMMDD}` when `-C`
  is given, otherwise the bare target.
- `dashboard.py` — local web console over the same CLI (`python3 dashboard.py
  [--port 8000] [--bind 127.0.0.1]`): projects, run launcher with live log
  streaming, per-project findings, one-click `verify/` launches, API-key
  manager for `.undertow.config`. Stdlib-only, solo-user by design (default
  bind loopback).
- `modules/` — one module per pipeline concern:
  - `config.py` — `.undertow.config` loader (tokens) + `engagements_dir()`:
    dedicated engagements root (`UNDERTOW_ENGAGEMENTS_DIR` env wins, then
    `ENGAGEMENTS_DIR` in config, then `engagements/` next to `undertow.py` —
    never the CWD).
  - `toolcheck.py` — Stage 0 tool registry/installers (apt/go/pipx/cargo/git)
    + Python dependency check; `gf` pattern pack install.
  - `setup.py` — engagement directory scaffold (`create_engagement`).
  - `runner.py` — shared subprocess/file helpers (`run_tool`, `StageResult`,
    `ToolResult`, read/write/merge helpers); enforces Rule 1.
  - `scope.py` / `scope_gate.py` — scope model (IP/CIDR + FQDN suffix minus
    exclusions) and the Stage 3 hard scope gate.
  - `knowledge.py` — baked-in attack-surface data: dangerous-path manifest,
    per-stack framework profiles + passive fingerprints, SSTI engine hints,
    OAuth/JS client-side patterns, outdated-library table. No runtime file or
    network dependency.
  - `subdomains.py` — Stage 1 (subscraper, subfinder, urlscan.io, dnsx PTR;
    optional github-subdomains and puredns/dnsgen bruteforce).
  - `http_probe.py` — Stage 2 (httpx alive probe; passive whatweb +
    passive-signature profiles merged into `framework_map.txt`;
    security-header/cookie/OAuth signal capture).
  - `ports.py` — Stage 4 (naabu + targeted `nmap -sV` + smap + Shodan).
  - `web_discovery.py` — Stage 5 (katana, gau, robots.txt/sitemap.xml
    harvest, ffuf, cariddi, WAF/403 split; merged URL pool filtered to valid
    in-scope URLs on confirmed reachable host/port pairs).
  - `js_analysis.py` — Stage 6 (live JS collection, jsleak, trufflehog,
    source-map recovery, beautification, client-side JS signal scan; optional
    semgrep).
  - `parameters.py` — Stage 6b (params from URLs/forms/JS/OpenAPI; x8
    parameter brute-force preferred with arjun fallback; `gf` triage into
    `Loot/vuln_candidates/`).
  - `attack_surface.py` — Stage 6c (auth/CSP/cookie profile, API-endpoint
    inventory + anonymous-access probe, client-side JS signals).
  - `screenshots.py` — Stage 7 (EyeWitness over hosts + Stage 4 nmap XML).
  - `cloud_assets.py` — Stage 8 (cloud_enum + public bucket listing).
  - `service_checks.py` — Stage 9 (wpscan, TLS, SSH, IKE, subzy,
    socialhunter, git exposure, deser/JWT cookie fingerprints, clickjack;
    optional nuclei/nikto).
  - `grading.py` — Stage 10 (severity + one-line rationale per finding, 8
    fixed vuln-type slots, framework-aware dangerous-leak grading).
  - `verification.py` — runs the whole `verify/` suite as subprocesses for the
    opt-in `--verify` flag.
  - `progress.py` — console stage progress.
- `verify/` — active vulnerability verification scripts: `common.py` shared
  engine + `xss.py`, `sqli.py`, `lfi.py`, `ssrf.py`, `ssti.py`, `redirect.py`,
  `idor.py`, `rce.py`, `debug_logic.py`, `graphapi.py`.
- `report/` — `generator_v2.py` + `templates/report_v2.html.j2` render the
  single self-contained `report.html`.
- `wordlists/` — bundled ffuf wordlist + parameter wordlist.
- `requirements.txt`, `.undertow.config.example`.

## Pipeline (Stages 0–11)

0. Tool check/install (`--check-tools [--install]`).
1. Subdomain enumeration (passive sources + optional bruteforce/PTR).
2. Alive-host probe (httpx across web ports; framework fingerprint).
3. **Hard scope gate** → `subdomain/INSCOPE_domain.txt`,
   `INSCOPE_subdomain_ip.txt` (+ audit-only `OUT_OF_SCOPE_domain.txt`).
4. Port/service scan (targeted port list + passive Shodan).
5. Web/URL discovery → `Loot/urls.txt` (merged pool, scope/port filtered).
6. JS analysis (live JS, secrets, source maps, beautify, client-side signals).
6b. Parameter discovery (URLs/forms/JS/OpenAPI + brute-force) →
   `Loot/params.txt`, `Loot/x8.txt` (or `arjun.txt`), `Loot/vuln_candidates/`.
6c. Attack surface mapping (auth/CSP/cookies, API endpoints + anonymous-access
   verdicts, client-side JS signals).
7. Screenshots (EyeWitness).
8. Cloud asset enumeration.
9. Service/vulnerability checks (wpscan, TLS, SSH, IKE, takeover, social
   links, git exposure, deser/JWT cookie fingerprints, clickjack; nuclei/nikto
   opt-in).
10. Grading — every finding gets Critical/High/Medium/Low/Info + one-line
    rationale, ranked most-likely-vulnerable → least-likely, sorted into 8
    fixed vuln-type slots (secret/misconfig/takeover/outdated/tls/access/
    injection/network).
11. Report generation → self-contained `report.html` (Dashboard / Attack
    Vectors / Leaked & Sensitive Data / Active Verification / Attack Surface
    Map / Recon Detail).

## Absolute rules

1. **One named output file per tool that actually runs.** If a tool didn't
   run, there's no file for it — never an empty placeholder.
2. **Hard scope gate at Stage 3.** Everything from Stage 4 onward reads only
   `INSCOPE_domain.txt` / `INSCOPE_subdomain_ip.txt`. In-scope iff it matches
   `scope.txt` (IP/CIDR) OR `web_scope.txt` (FQDN suffix) AND does NOT match
   `out-of-scope.txt` (exclusion always wins). `OUT_OF_SCOPE_domain.txt` is an
   audit record only — never read downstream.
3. **The client provides scope; the tool never expands it.** No ASN/BGP,
   reverse-WHOIS or SNI scraping. `-MD <domain>` just writes the supplied root
   domain into `web_scope.txt`.
4. Credential/password-spray is out of tool scope entirely.
5. **Vulnerability-candidate triage ≠ confirmed findings.** `gf`-matched
   candidates are for manual verification, never auto-exploited by the default
   run, and never shown on the graded Attack Vectors tab.
6. Active checks (Stage 9) run last, in-scope only; nuclei/nikto are opt-in
   behind `--vuln-scan`.
7. Stage 10 grading sorts most-likely-vulnerable → least-likely.

## Commands

- `undertow --check-tools [--install]` — Stage 0 tool check/install.
- `undertow <target> [-C "Client Name"] [-S scope.txt] [-WS web_scope.txt]
  [-MD example.com] [-OS out-of-scope.txt] [--vuln-scan] [--js-semgrep] ...` —
  full Stage 0–11 pipeline. At least one of `-S`/`-WS`/`-MD` is required.
- `undertow <target> -MD <domain> --recon-only` — Stages 1–8, then grading
  and report (Stage 9 recorded as not run).
- `undertow <target> --scan` (same `-C` if used) — Stages 9–11 on an earlier
  run's folder; refuses if `out-of-scope.txt` now excludes an approved host.
- `undertow <target> ... --verify [--verify-cookie COOKIE] [--verify-header
  'Name: Value'] [--verify-slow]` — opt-in active testing: after the pipeline
  (or `--recon-only` / `--scan`), run every `verify/` class against the
  engagement folder and re-render `report.html` with the Active Verification
  tab populated. Off by default — the default run never fires exploit payloads.
- `python3 dashboard.py [--port 8000] [--bind 127.0.0.1]` — engagement console.
- `python3 verify/<class>.py <engagement_folder> [options]` — run one verifier
  by hand against a completed engagement folder.
- `pip3 install -r requirements.txt`.

## verify/ — active vulnerability verification

Separate, explicitly-invoked scripts that send real payloads at in-scope hosts
to prove candidates are exploitable. `common.py` provides an independent
per-request scope re-check, candidate loading (gf candidates + x8/arjun params
+ `Loot/params.txt`), URL helpers, and the PoC HTML/finding-folder helpers.

Confirmation discipline (never a bare 200, never a single sample):

- **xss** — context/encoding probe + mutation batteries checked for exact,
  marker-bounded reflection; real headless-Chromium execution confirmation for
  GET findings; DOM-XSS tier (shared browser, alert markers, fragment pass);
  opt-in stored pass (`--stored`, submits non-login POST forms and re-fetches;
  `--cookie`/`--header` for auth-gated forms). Non-HTML responses
  (application/json, text/plain) are never confirmed as XSS.
- **sqli** — tier 1 error-based (known DB-error signature, reproduced, benign
  control clean), tier 2 boolean three-way over similarity, tier 3 time-based
  (>= 90% requested delay and >= 2x control across repeats; `--no-time` skips).
- **lfi** — control baseline (soft-404 guard) + traversal ladder; known-file
  signature reproduced on a second identical request.
- **ssrf** — metadata/loopback fetch ladder; distinctive cloud-metadata
  signature after scrubbing our own payload echo; loopback-only content goes
  to `needs_manual_review`, never confirmed.
- **ssti** — two independent random arithmetic canaries per engine syntax
  (`{{}}`, `${}`, `<%= %>`, `#{}`); Jinja2/Twig fingerprint.
- **redirect** — 3xx whose parsed `Location` hostname is a random marker host
  (reproduced); optional OAuth `code` capture; DOM tier via headless browser
  navigation to an in-scope marker path.
- **idor** — unauthenticated sensitive-endpoint exposure and object-swap
  (distinct records with sensitive fields), plus an authenticated
  cross-identity swap (operator `--cookie`/`--header`) confirmed only with
  identity/self-listing ownership proof; else `needs_manual_review`.
- **rce** — strictly non-destructive echo/sleep canaries; the marker is built
  in-shell from quoted fragments so input echo/error text cannot false-positive.
- **debug_logic** — debug-surface scan + console-command candidates confirmed
  only on verifiably internal data (env secrets, stack traces, heap dump,
  pprof/status/metrics, internal class names/addresses, trace headers).
- **graphapi** — GraphQL endpoint discovery, introspection schema
  confirmation, anonymous schema-driven root-field data queries. No
  batching/depth-abuse probes (DoS-shaped, manual only).

Outputs: `Loot/verification/<class>/<class>_verification.json` + `.txt` +
`all_findings.html` (self-contained overview) + per-finding folders with
`poc.html` (+ screenshot where applicable). The report's Active Verification
tab and the dashboard read these files.

## Report & dashboard

- `report.html` is a single self-contained file (inline CSS/JS, screenshots
  embedded as base64) with six tabs: Dashboard / Attack Vectors / Leaked &
  Sensitive Data / Active Verification / Attack Surface Map / Recon Detail.
- The dashboard maps the engagement-folder layout onto projects: client name
  is the lineage key (`-C` value), folders under the engagements root are
  runs, `previous/` snapshots are archived runs. Solo-user by design — no
  login layer, default bind 127.0.0.1.

## Development notes

- Python stdlib + `requests`, Jinja2 (`report/`), Selenium (verify browser
  tiers); external recon tools are orchestrated via subprocess (registry in
  `modules/toolcheck.py`).
- Engagement data is never committed: `engagements/`, `output/`,
  `.dashboard/`, `.undertow.config` are gitignored.
- No automated test suite/CI yet.
