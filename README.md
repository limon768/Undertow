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
> **Use only against targets you are explicitly authorized to test.** UNDERTOW sends
> real traffic: web probing, port scans, content and parameter brute-forcing
> (including POST forms) and vulnerability checks.

UNDERTOW takes a client's scope, runs a recon pipeline modelled on a manual
external pentest, ranks what it finds, and writes a single HTML report.

## Install

Built for Kali Linux. You need Python 3.9+, `git`, `go`, `pipx` and `sudo`.

```bash
git clone https://github.com/limon768/Undertow.git
cd Undertow
python3 undertow.py --check-tools --install
```

`--install` installs the external tools, the `gf` patterns and the WPScan
database, then prints a `Summary:`. Installer output goes to `install.log`.
Rerun it now and then to refresh the WPScan database. Scans never download these.

To see what is missing without installing anything:

```bash
python3 undertow.py --check-tools
```

Not handled by the installer:

- **Shodan CLI** (optional): run `shodan init <API key>` once.
- **puredns and dnsgen** (only for `--wordlist`): install them yourself.

## Quick start

```bash
# The client only gave a domain
python3 undertow.py example.com -MD example.com --timeout 900

# The client gave scope files
python3 undertow.py example.com -S scope.txt -WS web_scope.txt -OS out-of-scope.txt -C "Acme Corp" --timeout 900
```

Open `report.html` in the results folder, which is `example.com/`, or
`Acme_Corp_YYYYMMDD/` with `-C`. The folder is created where you run the command.
Keep results out of the repository: they hold client data.

`--timeout` is the limit per tool in seconds (default 180). Slow tools need more.

## Run modes

| Mode | Command | What runs |
|---|---|---|
| Full | `undertow.py <target> <scope>` | All stages |
| Recon only | add `--recon-only` | Stages 1-8, grading and report. Still active traffic |
| Checks only | `undertow.py <target> --scan` | Stage 9, grading and report, reusing an earlier run |

- A full or recon-only run first moves the earlier results to `previous/<time>/`.
- `--scan` takes no scope flags. It stops if `out-of-scope.txt` now excludes a host
  that the earlier run approved. Use the same `-C` as the first run, if any.
- There is no resume: an interrupted run starts again.

## Scope

At least one of these is required:

| Flag | Contents |
|---|---|
| `-S` | `scope.txt`: IP addresses and CIDR ranges |
| `-WS` | `web_scope.txt`: domain suffixes |
| `-MD` | One root domain, when there are no scope files |
| `-OS` | `out-of-scope.txt`: exclusions, optional |

A host is in scope if it matches `scope.txt` or `web_scope.txt` **and** is not
excluded. An exclusion always wins.

- Excluded hosts are removed before any probing.
- Stage 2 probes the other discovered hosts **before** the Stage 3 scope gate
  decides which are in scope.
- From Stage 4 on, only approved hosts and addresses are used.
- Every address in `scope.txt` is port-scanned, for ranges up to 4096 addresses,
  so large scopes take much longer.
- The tool never expands scope: no ASN, reverse-WHOIS or acquisition hunting.

## Stages

| # | Stage | What it does | Main tools |
|---|---|---|---|
| 1 | Subdomains | Passive sources, reverse DNS, optional brute force | subscraper, subfinder, urlscan.io, dnsx |
| 2 | Alive hosts | Web probe and framework fingerprint | httpx, whatweb |
| 3 | Scope gate | Locks the in-scope list | built in |
| 4 | Ports | Targeted port list (not all 65535), Shodan data | naabu, nmap, smap, Shodan |
| 5 | Web discovery | Crawl, archived URLs, content brute force | katana, gau, ffuf, cariddi |
| 6 | JavaScript | Secrets, links, source maps, outdated libraries | jsleak, trufflehog |
| 6b | Parameters | Collects names from URLs, forms and JavaScript, then brute-forces them | arjun, gf |
| 7 | Screenshots | Web pages of in-scope hosts | EyeWitness |
| 8 | Cloud assets | Public buckets for a company keyword | cloud_enum |
| 9 | Service checks | WordPress, TLS, SSH, IKE, takeover, `.git`, cookies, clickjacking | wpscan, sslscan, testssl.sh, ssh-audit, ike-scan, subzy |
| 10 | Grading | Severity and reason for every finding | built in |
| 11 | Report | One self-contained HTML file | built in |

Stage 8 runs only with `-C` or `--cloud-keyword`. The keyword is never guessed.

## Optional checks

| Flag | Adds | Why it is off by default |
|---|---|---|
| `--vuln-scan` | nuclei and nikto | Active and noisy |
| `--js-semgrep` | semgrep on the JavaScript | Weak on minified code |
| `--wordlist PATH` | Subdomain brute force | Heavy DNS traffic |
| `--shodan-use-cli` | Authenticated Shodan lookups | Costs a query credit per IP |

API tokens go in `.undertow.config` (`GITHUB_TOKEN`, `WPSCAN_API_TOKEN`), which has
commented examples. **The file is tracked by git**, so do not commit real tokens.

`python3 undertow.py --help` lists every flag.

## Reading the report

| Tab | Contents |
|---|---|
| Dashboard | Counts, top findings, and checks that were skipped or failed |
| Attack Vectors | All findings, most likely first |
| Leaked & Sensitive Data | Secrets and public data stores |
| Recon Detail | Hosts, ports, parameters, endpoints, screenshots, manual checklist |

- **Check the "skipped, failed or incomplete" table first.** A missing finding from
  one of those checks does not mean the target passed it.
- **Verify findings before reporting them.** Many come from version strings,
  patterns or status codes.
- **Candidates are not findings.** `Loot/vuln_candidates/` lists URLs and
  parameters worth testing by hand for injection, redirects and similar.

## What it does not do

- No exploitation and no attack payloads, so injection, XSS, XXE and template
  injection are not confirmed.
- No login or authenticated testing, and no password attacks.
- Web checks use ports 80 and 443. Other web ports are probed, port-scanned and can
  be screenshotted, but get no further checks.
- Outdated JavaScript libraries are detected only when the target hosts the file,
  not when it comes from a CDN.

## Framework knowledge

Stage 2's fingerprint changes how Stage 10 grades a finding (an exposed `.env` on
Laravel ranks higher than on an unknown stack) and produces
`Loot/manual_test_plan.txt`, a per-stack checklist. The data is in
`modules/knowledge.py`.

## More

- [`CLAUDE.md`](CLAUDE.md): design notes and the rules to keep when changing the code
- [`docs/workflow_v2.html`](docs/workflow_v2.html): the original pipeline spec, which
  predates Stage 6b and the run modes
- Bundled wordlists: `wordlists/` (parameter list attribution in
  `wordlists/params.LICENSE.txt`)
