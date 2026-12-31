<div align="center">

```
   __  ___   ______  __________  __________ _       __
  / / / / | / / __ \/ ____/ __ \/_  __/ __ \ |     / /
 / / / /  |/ / / / / __/ / /_/ / / / / / / / | /| / /
/ /_/ / /|  / /_/ / /___/ _, _/ / / / /_/ /| |/ |/ /
\____/_/ |_/_____/_____/_/ |_| /_/  \____/ |__/|__/
```

**Recon automation for authorized external pentest engagements**

</div>

---

> [!WARNING]
> **For use only against targets you are explicitly authorized to test.** This tool
> orchestrates active scanning and vulnerability probing against
> real external infrastructure. Running it against anything without a signed
> engagement/authorization in place is unauthorized access.

## What this is

UNDERTOW is an 11-stage recon pipeline that mirrors a real manual pentest
methodology. It orchestrates ~33 external CLI tools via `subprocess`, enforces a
hard client-provided scope gate before anything active happens, grades every
finding it produces, and renders a single self-contained HTML report suitable
for client delivery.

```
subdomain enum ──▶ alive-host probe ──▶ SCOPE GATE ──▶ ports / web / JS / screenshots
                                             │          / cloud / service checks
                                             │                      │
                                     (hard boundary)                ▼
                                             │              grading (severity +
                                             └──────────▶   ranking) ──▶ report.html
```

## The pipeline

| # | Stage | What it does | Key tools |
|---|-------|---------------|-----------|
| 0 | Tool check | Verifies (and optionally installs) every external tool the pipeline needs; import-checks and auto-installs the repo's own Python deps (`requirements.txt`) | `--check-tools --install` |
| 1 | Subdomain enumeration | Passive (cert transparency, archives) + active (brute-force, reverse DNS) discovery | subscraper, subfinder, urlscan.io, dnsx |
| 2 | Alive host discovery | HTTP/HTTPS probe across an expanded port list (+ framework fingerprint: tech-detect + passive `whatweb -a 1` + signature profiles → `framework_map.txt` for Stage 10) | httpx, whatweb |
| 3 | **Scope gate** (hard boundary) | IP/CIDR + FQDN-suffix match, minus explicit exclusions — everything downstream reads only this output | native, `ipaddress`-based |
| 4 | Port scan | Targeted port list (no `-p-` sweep) + passive Shodan/InternetDB | naabu, nmap, smap, Shodan |
| 5 | Web/URL discovery | Crawl + archive + content bruteforce + robots.txt/sitemap.xml harvest + OpenAPI schema harvest; the merged URL pool is filtered to in-scope hosts/confirmed ports (third-party links scraped off customer pages are never probed) | katana, gau, ffuf, cariddi, gf |
| 6 | JS analysis | JSRecon methodology — live JS → secrets/links → verified-live check. Automatically recovers source maps and beautifies what's left minified | katana, gau, httpx, jsleak, trufflehog, (opt-in: semgrep) |
| 6b | Parameter discovery | Param names from URLs/forms/JS/OpenAPI schemas, x8 parameter brute-force (arjun fallback), `gf` pattern triage into `Loot/vuln_candidates/` | x8, arjun, gf |
| 6c | Attack surface mapping | Authentication/CSP/cookie profile, API-endpoint inventory with anonymous-access probe, client-side JS signal scan — feeds the report's Attack Surface Map tab | native |
| 7 | Screenshots | EyeWitness over in-scope hosts + Stage 4's discovered HTTP(S) services | eyewitness |
| 8 | Cloud assets | Brand-keyword bucket/container enumeration, public buckets auto-listed | cloud_enum |
| 9 | Service/vuln checks | WordPress, TLS, SSH, IKE, subdomain takeover, social-link rot, git exposure, deser/JWT cookie fingerprints, clickjack — run last, in-scope only | wpscan, sslscan, testssl.sh, ssh-audit, ike-scan, subzy, socialhunter, (opt-in: nuclei, nikto) |
| 10 | **Grading** (core deliverable) | Every finding gets Critical/High/Medium/Low/Info + a one-line rationale, ranked most-likely-vulnerable → least-likely; content-discovery hits graded against a dangerous-leak manifest with framework-aware severity (e.g. `.env` on Laravel = critical/APP_KEY-class); detected stacks also get a priority-ordered manual test plan (`Loot/manual_test_plan.txt`) | native |
| 11 | Report generation | Single self-contained `report.html` — Dashboard / Attack Vectors / Leaked & Sensitive Data / Active Verification / Attack Surface Map / Recon Detail | native (Jinja2) |

## Installation

```bash
git clone https://github.com/limon768/Undertow.git
cd Undertow
python3 undertow.py --check-tools --install
```

The repo's Python dependencies (`requirements.txt`) don't need a separate install
step — every run import-checks them and pip-installs anything missing automatically
(with a PEP 668 `--break-system-packages` fallback on Kali/Fedora if the system
interpreter is externally managed).

`--check-tools` reports every external tool's status (`OK` / `MISSING` / `MANUAL`);
`--install` auto-installs what it can (apt/go/pipx, or clones+venvs the handful of
lightweight Python tools that aren't packaged anywhere). One tool has no
unattended installer (the `shodan` CLI needs `shodan init <api-key>` run once by
hand) — it is flagged `MANUAL` with a note on what to do.

## Quick start

```bash
# Client already handed over scope files
python3 undertow.py example.com -S scope.txt -WS web_scope.txt -OS out-of-scope.txt -C "Acme Corp"

# No scope files at all — a bare root domain is enough
python3 undertow.py example.com -MD example.com -C "Acme Corp"
```

That's it — one command scaffolds the engagement folder, populates it, and ends
with a finished `report.html` inside it. See `python3 undertow.py --help` for the full
flag reference (organized by stage, with worked examples in the epilog).

**At least one of `-S` / `-WS` / `-MD` is required** — the tool refuses to run
without scope to gate on. Multiple may be combined (unioned).

### Everything on — every check enabled

The pipeline's core stages (ports, web/URL/param discovery, JS, screenshots,
cloud, service checks) are always on. Three checks are opt-in because they're
slower, louder, or cost credits — pass all of them for a max-coverage run:

```bash
# Max coverage: all opt-in checks enabled (slow + loud — opt-in for a reason)
python3 undertow.py example.com \
  -S scope.txt -WS web_scope.txt -OS out-of-scope.txt \
  -C "Acme Corp" \
  --vuln-scan \
  --js-semgrep \
  --shodan-use-cli \
  --wpscan-api-token "$WPSCAN_API_TOKEN"
```

- `--vuln-scan` — nuclei (Stage 6 credential-disclosure pass + Stage 9 CVE/DNS
  templates) and nikto
- `--js-semgrep` — semgrep scan over recovered/beautified JS
- `--shodan-use-cli` — authenticated `shodan host` (needs `shodan init` once;
  costs 1 query credit per in-scope IP)
- `--wpscan-api-token` is optional but avoids WPScan rate-limits (also settable
  via `WPSCAN_API_TOKEN` in `.undertow.config`)
- Stage 8 (cloud_enum) runs as long as `-C` (or `--cloud-keyword`) is given

For a one-time pre-flight verification that every external tool is installed:
`python3 undertow.py --check-tools --install` (checks + installs, then exits).

### Full chain — recon + active verification in one run

`--verify` is the opt-in switch that runs every `verify/` class right after the
pipeline and refreshes the report's Active Verification tab (the default run
never fires exploit payloads — rule 5):

```bash
python3 undertow.py example.com -MD example.com -C "Acme Corp" \
  --verify --verify-cookie "session=..."
```

- `--verify-cookie` / `--verify-header 'Name: Value'` supply an authenticated
  session to the verifiers that accept auth (stored-XSS pass, authenticated
  IDOR swap, debug surfaces, GraphQL).
- `--verify-slow` additionally runs the time-based sleep tiers (sqli/rce);
  skipped by default.

## Scope model — the one hard rule

A host is in-scope **only if** it matches `scope.txt` (IP/CIDR) or `web_scope.txt`
(FQDN suffix), **and** does not match `out-of-scope.txt` (explicit exclusion always
wins, even over an otherwise-valid match). Everything from Stage 4 onward reads
*only* `INSCOPE_domain.txt` / `INSCOPE_subdomain_ip.txt` — `OUT_OF_SCOPE_domain.txt`
is an audit record, never read again downstream, no exceptions.

The tool **never expands scope on its own** — no ASN/BGP discovery, no
reverse-WHOIS, no SSL-SNI cloud-IP scraping, no acquisition hunting. Scope comes
only from what the client/user provides. If you don't have scope files at all,
`-MD <domain>` writes a bare root domain into `web_scope.txt` directly — it is not
a scope-expansion mechanism, just a convenience for a client that only gave you a
domain name verbally.

## Bundled wordlist

Stage 5's content discovery ships with its own wordlist (`wordlists/wordlist.txt`):
a curated merge of the common web-path baseline plus a quick-hit canary list
(high-signal config-leak/debug-panel paths), case-insensitively deduped — 4,910
entries. `--ffuf-wordlist <path>` overrides it.

## Engagement folder layout

Running against a target auto-creates the engagement directory and populates it in
the same run (no separate scaffold step). Pass `-C "Client Name"` to name it
`{Client_Name}_{YYYYMMDD}`; without it, the folder is just named after the target
domain.

Every engagement folder is created under a dedicated root — `engagements/` next to
`undertow.py` — never the repo root, so the tool's directory stays the tool and not
a pile of engagement data. Override with `ENGAGEMENTS_DIR` in `.undertow.config`
or the `UNDERTOW_ENGAGEMENTS_DIR` env var (e.g. to keep engagement data on a
separate drive). `--scan` and the dashboard still find folders created before the
dedicated root existed (they live directly in the repo root, legacy).

```
engagements/Acme_Corp_20261001/
├── scope.txt, web_scope.txt, out-of-scope.txt, Note.txt   (your scope inputs)
├── subdomain/      INSCOPE_domain.txt, INSCOPE_subdomain_ip.txt,
│                   OUT_OF_SCOPE_domain.txt, alive_domain.txt,
│                   framework_map.txt, whatweb_frameworks.txt, eyewitness/, ...
├── nmap/           naabu.txt, nmap.txt, smap.txt, shodan.txt, eyewitness/
├── Loot/           katana.txt, gau.txt, x8.txt, cariddi.txt,
│                   manual_test_plan.txt, vuln_candidates/
├── dirbrute/       ffuf_<host>.txt
├── JS/             jsleak.txt, trufflehog.txt, recovered_src/, beautified/, ...
├── MISC/           cloud_assets.txt, sslscan.txt, ike-scan.txt, subzy.txt,
│                   deser_cookies.txt, git_exposure.txt, ...
├── wpscan/         <host>.txt
├── attack_vectors.json / attack_vectors.txt   (Stage 10 — the ranked findings)
└── report.html     (Stage 11 — the client deliverable, open this one)
```

**Rule 1, absolute:** one named output file per tool that actually runs. If a tool
didn't run (missing, skipped, opt-in not set), there's no file for it — never an
empty placeholder pretending it ran.

## Baked-in framework knowledge

Stage 2 fingerprinting is three-way merged: httpx tech-detect + a passive
`whatweb -a 1` pass + UNDERTOW's own passive-signature profiles (cookie names,
headers, body markers — one plain GET per alive host, pure Python). The merged
`framework_map.txt` then drives three things:

- **Grading severity** — the same leak grades differently per stack (`.env` on
  Laravel = critical/APP_KEY-chain; on an unfingerprinted host = high).
- **`Loot/manual_test_plan.txt`** — per detected stack, a priority-ordered
  manual checklist (which bug classes are the frequent root cause on that stack,
  which config paths and dev endpoints to check), written by Stage 10.
- **The report's Recon Detail tab** — a per-host focus-areas panel linking to
  the test plan.

The knowledge lives entirely in `modules/knowledge.py` — 16 stack profiles plus
the dangerous-path manifest, deserialization cookie fingerprints, and the SSTI
engine matrix. It's part of the codebase: no runtime file reads, no network
lookups, nothing to download or update separately.

## Opt-in / gated flags

Some stages run intrusive or noisy checks that are never on by default:

| Flag | Gates | Why it's opt-in |
|------|-------|------------------|
| `--vuln-scan` | nuclei (Stage 6 cred-disclosure + Stage 9 CVE/DNS templates), nikto | Active, noisy, CVE-signature scanning |
| `--js-semgrep` | `semgrep scan --config auto --verbose` on recovered/beautified JS | Weak hit-rate on black-box minified JS — additive, not load-bearing |
| `--wordlist <path>` | puredns+dnsgen permutation bruteforce (Stage 1) | Can generate a *lot* of DNS traffic |
| `--shodan-use-cli` | Authenticated `shodan host` lookups instead of free InternetDB | Costs one query credit per in-scope IP |

## Report

`report.html` is a single, fully self-contained file (inline CSS/JS, screenshots
embedded as base64) — no server, no external CDN, opens standalone in any browser
for client delivery. Six tabs:

- **Dashboard** — stat tiles, findings-by-severity and findings-by-vector-type bars, top 5 attack vectors
- **Attack Vectors** — the full Stage 10 ranking, client-side filterable by severity and vuln-type
- **Leaked & Sensitive Data** — every secret/credential/public-data-store finding, surfaced prominently rather than buried in raw tool output
- **Active Verification** — findings from the `verify/` tools (below), when they've been run: confirmed XSS/SQLi with copy-paste PoC curls, browser-confirmed execution screenshots, and per-finding PoC pages
- **Attack Surface Map** — Stage 6c's authentication/CSP/cookie profile, the API-endpoint inventory with anonymous-access verdicts, and client-side JS signals
- **Recon Detail** — collapsible per-stage supporting evidence (scope gate, subdomains, ports, JS endpoints, WPScan, service checks, cloud assets, screenshots) plus the manual vuln-candidate checklist, an engine-aware SSTI verification playbook when `ssti.txt` has candidates, and per-stack focus areas from the framework profiles

## Active verification (`verify/`)

The pipeline never auto-exploits anything — `gf`-matched candidates stay a
manual-verification checklist by design. `verify/` is that manual step,
semi-automated: standalone scripts you run by hand against a completed
engagement folder, sending real payloads at in-scope hosts to *prove* a
candidate is exploitable:

```bash
python3 verify/xss.py engagements/Acme_Corp_20261001        # reflected + DOM + stored XSS
python3 verify/sqli.py engagements/Acme_Corp_20261001       # error/boolean/time SQLi
python3 verify/lfi.py engagements/Acme_Corp_20261001        # path traversal / file read
python3 verify/ssrf.py engagements/Acme_Corp_20261001       # metadata / loopback fetches
python3 verify/ssti.py engagements/Acme_Corp_20261001       # template injection canaries
python3 verify/redirect.py engagements/Acme_Corp_20261001   # open redirect (HTTP + DOM)
python3 verify/idor.py engagements/Acme_Corp_20261001       # object-reference / access control
python3 verify/rce.py engagements/Acme_Corp_20261001        # non-destructive command injection
python3 verify/debug_logic.py engagements/Acme_Corp_20261001  # debug surfaces / internal data
python3 verify/graphapi.py engagements/Acme_Corp_20261001   # GraphQL introspection + queries
```

Each sends payloads only where the engagement's authorization covers active
testing. Output goes to `Loot/verification/<class>/` (`<class>_verification.txt` +
`.json`, a self-contained `all_findings.html` overview, and per-finding
`poc.html` + screenshot folders) and feeds the report's Active Verification
tab — never the graded Attack Vectors tab, which stays recon-evidence-only.
`--verify` (above) runs the whole suite automatically after the pipeline.

## Engagement console (`dashboard.py`)

`python3 dashboard.py` starts a local web console over the same pipeline —
projects (client, target, authorized scope, notes, lifecycle status), runs
launched from a project with live streaming output, per-project findings with
the report's visual language, one-click `verify/` launches, and an API-key
manager for `.undertow.config`. Same argv the CLI builds — no separate code
path. Solo-user by design: no login, default bind 127.0.0.1 (use `--bind`
deliberately to reach it from another box).


