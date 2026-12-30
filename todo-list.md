# UNDERTOW — Gap Analysis & AI Handoff Todo List

## 0. Metadata & how to use this file

- **Tool analysed:** UNDERTOW (`E:\WriteUp\UnderToW`, v0.1.0, 11-stage recon pipeline + `verify/`).
- **Reference used:** `G:\mega\Arcanium\The Bug Hunters Methodology [Core] 2026\AI\TBHM-2026-Master-Reference.md` (the actual filename on disk; no `reference.md` exists in that folder).
- **Date:** 2026-12-29.
- **Method:** read the full TBHM 2026 master reference (Day 1–3 methodology, framework cheatsheet, tool inventory, command book, tips) and compared every technique against the real code in `undertow.py`, `modules/*.py`, `verify/*.py`, `report/*`, `wordlists/*`, and `CLAUDE.md`.
- **Guardrails respected:** any TBHM technique that conflicts with `CLAUDE.md`'s absolute rules (scope expansion via ASN/reverse-WHOIS/acquisitions/reverse-DMARC, credential spray, default auto-exploitation, 9th vtype slot) is listed under **Section 2 — Deliberate non-gaps** and must **not** be implemented without an explicit product decision.
- **Priority legend:** **P0** = highest-value TBHM practice missing and directly usable in an existing stage; **P1** = meaningful coverage/quality gap; **P2** = polish, hygiene, or optional/out-of-scope-adjacent.
- **How to feed this to an AI:** pick one task ID (`T01`, `T02`, …), paste its "Feed-to-AI prompt" block plus the "Guardrails" block from Section 5; ask the AI to implement only that task, show a plan first, then edit code and validate. Work top-down by priority.

---

## 1. What UNDERTOW already covers (baseline, do not redo)

- **Stage 1 subdomains:** subscraper (`-m all`), subfinder (`-all`), urlscan.io API, optional github-subdomains (single token), dnsx `-ptr` reverse DNS, opt-in puredns brute force + dnsgen permutation (`--wordlist`).
- **Stage 2 alive hosts:** httpx (expanded web port list, title/status/IP/tech-detect/web-server) + passive whatweb `-a 1` + native `knowledge.py` passive signature pass → `alive_domain.txt`, `login_endpoints.txt`, `framework_map.txt`, `security_headers.json` (CSP, cookie flags, OAuth providers).
- **Stage 3 hard scope gate:** `INSCOPE_domain.txt` / `INSCOPE_subdomain_ip.txt` / `OUT_OF_SCOPE_domain.txt`, stdlib `ipaddress` + suffix matching, exclusions applied pre-probe.
- **Stage 4 ports:** naabu, targeted nmap `-sV -p`, smap, Shodan InternetDB/CLI, cached raw nmap XML.
- **Stage 5 web discovery:** katana crawl, gau archive URLs, ffuf content discovery per host with bundled ~4900-entry quick-hit wordlist, cariddi, WAF/403 split via httpx `-cdn`.
- **Stage 6 JS:** katana `-jc` + gau JS URL collection, vendor/CDN library filter, httpx liveness, jsleak, trufflehog, source-map recovery from `sourcesContent`, js-beautify fallback, client-side signal scan (postMessage, storage tokens), outdated first-party library version checks, opt-in semgrep and nuclei creds.
- **Stage 6b parameters:** URL/HTML-form/JS parameter-name collection → `Loot/params.txt`, arjun GET/POST batches (50 URLs/host cap), gf candidate triage into 9 classes.
- **Stage 7 screenshots:** EyeWitness over in-scope domains and nmap HTTP(S) XML with `--prepend-https`.
- **Stage 8 cloud:** cloud_enum by keyword + native public S3 bucket check.
- **Stage 9 service checks:** wpscan, sslscan/testssl.sh, ssh-audit, ike-scan, subzy (http+https), socialhunter, git-exposure format check, deser/JWT cookie fingerprint, clickjacking PoC, opt-in nuclei/nikto.
- **Stage 10 grading / Stage 11 report:** 8 vtype slots, severity-first ranking, framework-aware dangerous-path manifest, unsupported-software table, manual test plan, standalone HTML report with skipped/failed table and recon detail.
- **`verify/`:** manual-verification-only XSS and SQLi exploitability checkers with browser confirmation and per-finding PoC HTML.

---

## 2. Deliberate non-gaps (do NOT implement without changing project rules)

- **ASN/IP expansion, reverse-WHOIS, reverse-DMARC, acquisition hunting, Microsoft-tenant apex discovery, cloud cert-range scraping:** TBHM Day 1 treats scope as a starting point (§1.2, §1.4), but UNDERTOW absolute rule 3 forbids scope expansion. Do not add `asnmap`, `caduceus` over external ranges, Whoxy, `dmarc_recon.py`, Tracxn/PitchBook/OCCRP/SEC queries as scanning inputs.
- **Password spraying / credential stuffing / Medusa-style service brute force:** TBHM mentions this for red team (Day 3 Q&A), but absolute rule 4 keeps it manual and out of tool scope.
- **Auto-exploitation and payload spraying in the default pipeline:** TBHM quick-hit classes include active exploitation; absolute rule 5 keeps gf candidates ungraded and non-exploited. Exploitability checks stay opt-in under `verify/` only.
- **Cloud metadata / SSRF exploitation payloads in the default pipeline:** keep these as `verify/`-style opt-in verification, never Stage 9 defaults.
- **A 9th vulnerability/vtype category:** report design caps the palette at 8 vtype slots; do not add slots.
- **Secrets/tokens committed to the repo:** `.undertow.config` is tracked; AI must not write real keys or client data into tracked files.
- **Authenticated-by-default scanning:** TBHM says most value is behind auth (Day 3 iceberg), but UNDERTOW README declares no login/authenticated testing by default. Any auth support must be explicitly opt-in (see T14), never default.
- **Scope leakage via redirects:** TBHM flags this (§3.8); UNDERTOW must keep in-scope URL filtering for anything that exercises URLs, so do not add broad follow-redirects without a scope re-check.

---

## 3. Identified gaps (prioritized)

### P0 — Highest-value missing TBHM practices

#### T01 — Continuous change monitoring is completely absent (TBHM "highest-value habit")

- [ ] **Identified gap:** UNDERTOW is point-in-time only; there is no host baseline/diff monitor, no periodic quick-hits cron mode, and no certificate-transparency monitoring.
- **TBHM reference:** §2.8 "Change monitoring (the highest-value habit)", §1.5 step 5 (Gungnir), §9.1 tip 8–9 and 40, §11.3 step 4; case studies in §2.11 (Uber SSRF, Concourse CI, Slack `.git`) all depend on hourly/daily monitoring.
- **Code location:** no monitor module exists; `undertow.py` only has full / `--recon-only` / `--scan` one-shot modes; `_archive_previous_run()` moves old results to `previous/<ts>/` but never compares them.
- **AI step-by-step:**
  - **Step 1 —** Add a new `modules/monitor.py` with two explicit modes: `undertow <target> --monitor-baseline` (store per-host HTML snippet/body hash + headers snapshot under `<engagement>/monitor/baseline.json`) and `undertow <target> --monitor-diff` (fetch in-scope hosts again, compute text similarity/line diff, report only hosts where ~10–20% of content changed).
  - **Step 2 —** Add a `--monitor-cron` mode that re-runs a compact quick-hits ffuf pass from the bundled quick-hit subset against every live in-scope host and appends new/changed hits to `monitor/changes.jsonl`; keep it in-scope only and respect a configurable thread/RPS cap.
  - **Step 3 —** Add Markdown/JSON change report output (`monitor/changes.md`) and surface a "Changes since last baseline" panel in `report/generator_v2.py` + `report/templates/report_v2.html.j2`, using the existing empty-state wording pattern (ran-with-no-change / not-run / changes found).
  - **Step 4 —** Add optional `--ct-monitor` that queries a public CT-log source (crt.sh or certstream-style feed) for newly issued certs for in-scope suffixes and writes new hostnames to `monitor/new_certs.txt` for manual review only — never auto-probe them without passing the normal scope gate.
  - **Step 5 —** Document in `README.md` and `CLAUDE.md`; test baseline → intentional local content change → diff detects it; ensure no traffic goes to out-of-scope hosts.
- **Feed-to-AI prompt:**
  ```text
  Implement task T01 from E:\WriteUp\UnderToW\todo-list.md. Add continuous change monitoring to UNDERTOW: baseline/diff of in-scope host content (~10-20% change threshold, not raw hash), a quick-hits cron mode, optional CT-log new-cert watch output for manual review, change report files under <engagement>/monitor/, and a report panel with definitive empty states. Respect the scope gate (INSCOPE_domain.txt only), keep all existing behavior unchanged, ask for a plan first, then implement and test against a local test server.
  ```

#### T02 — JavaScript endpoint/parameter extraction is shallow (no AST extraction like jsluice)

- [ ] **Identified gap:** Stage 6 collects `.js` URLs and scans for secrets/links/client-side signals, but it never runs AST-based endpoint/parameter extraction; TBHM's core JS workflow (jsluice → endpoints + query/body params → wordlists → replay) is missing, as is xnLinkFinder/LinkFinder-style extraction over raw responses.
- **TBHM reference:** §3.7 JavaScript analysis (jsluice, JSLUICE++, xnLinkFinder, GAP, JS Scout, source maps, build history), §2.10 skill step 5, §8.13.
- **Code location:** `modules/js_analysis.py` has no jsluice/XNL extraction; `_scan_client_side_js()` only regex-scans postMessage/storage patterns; `modules/parameters.py` does limited inline-JS parameter name extraction but does not consume structured endpoint output.
- **AI step-by-step:**
  - **Step 1 —** Add jsluice to `modules/toolcheck.py` (`TOOLS` registry + installer) and `undertow.py`'s `CHECKED_TOOLS`, plus an opt-in CLI flag `--jsluice` (or default-on with graceful skip if binary missing — prefer default-on with Rule-1 `ToolResult` skip reporting).
  - **Step 2 —** In `modules/js_analysis.py`, run `jsluice urls <file>` and `jsluice secrets <file>` over downloaded live JS, plus recovered source-map files and beautified files; write `JS/jsluice_urls.txt` and `JS/jsluice_secrets.txt` as their own named files (Rule 1).
  - **Step 3 —** Extract endpoint/query/body parameter names from jsluice output into a structured list consumed by `modules/parameters.py` (`Loot/params.txt` merge), while still applying `scope.filter_inscope_urls` before any candidate URL is used.
  - **Step 4 —** Add raw-response saving for crawl/ffuf/httpx (temp dir under engagement) and run an XNL/LinkFinder-style extraction pass over those responses into `JS/links_from_responses.txt`; feed new URLs into `Loot/urls.txt` after scope filtering.
  - **Step 5 —** Handle inline `<script>` blocks and HTML comments (TBHM Appendix A.2) during crawl parsing, writing discovered endpoints/comments of interest to their own output file.
  - **Step 6 —** Add tests using a local test server serving a minified bundle with a source map, an inline script, and a raw HTML comment with a route; verify endpoints/params are extracted, scoped, and reported.
- **Feed-to-AI prompt:**
  ```text
  Implement task T02 from E:\WriteUp\UnderToW\todo-list.md. Add AST-based JS endpoint and parameter extraction to Stage 6 using jsluice (urls/secrets) plus a LinkFinder-style pass over saved raw responses and inline scripts/HTML comments. Write each tool's output to its own named file (Rule 1), scope-filter every URL against INSCOPE_domain.txt, feed extracted params into Stage 6b, and add toolcheck/registry/CLI wiring plus tests against a local server.
  ```

#### T03 — WAF-aware triage and 403 handling are incomplete

- [ ] **Identified gap:** Stage 2 probes with `-threads 100` and only checks `-cdn` in Stage 5; there is no origin-403 vs WAF-403 decision rule, no WAF vendor classification in the report, no recursive fuzzing beneath 403 paths, and no 403-bypass/origin-discovery checks.
- **TBHM reference:** §2.5 "Live-host validation and WAF-aware triage" (Apache/NGINX 403 = invitation, Akamai/Cloudflare 403 = wall; 15 threads safe default), §3.8 "403 and WAF bypass" (NoMore403 concepts, origin discovery, UA rotation, stay under radar, never assume 403 is inaccessible), §9.1 tips 11–14, §7.10 tool table.
- **Code location:** `modules/http_probe.py` lines ~259–270 (httpx `-threads 100`, no WAF/UA/limit flags); `modules/web_discovery.py` `_run_waf_403_split()` only writes `nowaf_subs.txt` and `403_subs.txt`; `modules/grading.py` `_grade_nowaf()` grades the CDN split but no 403-bypass stage exists.
- **AI step-by-step:**
  - **Step 1 —** Make httpx concurrency configurable (`--threads`, default 15 per TBHM WAF-safe ceiling) and add `-random-agent`, `-follow-redirects` only via in-scope re-check hook, `-location`, `-asn`, `-no-fallback`, `-probe-all-ips` where the installed httpx supports them; record which flags were actually applied in `run_status.json`.
  - **Step 2 —** Add a native classification pass (or use httpx `-cdn`/headers/body fingerprints in `knowledge.py`) that labels each 403 as `origin-403` vs `waf-block` (Akamai/Cloudflare/F5/AWS WAF/Imperva signatures from headers + body reference IDs); write `subdomain/403_classified.txt` with the rule used.
  - **Step 3 —** For `origin-403` hosts, recurse ffuf beneath the 403 path prefix (e.g. `/admin/FUZZ`, depth 2) and add `-recursion`/`-recursion-depth` support to Stage 5 ffuf, gated by a request budget.
  - **Step 4 —** Add an opt-in `--bypass-403` pass (default off, documented as active) implementing safe application-level 403 checks: verb tampering, common header tricks, path suffix/case variants, trailing slash/dot tricks; grade any resulting access-control bypass as a finding with evidence. Do NOT auto-use WAF-padding/proxy rotation by default.
  - **Step 5 —** Optionally add origin-discovery hints (origin.*, dev/uat/qa/ww1/ww2 hostname guesses from in-scope suffixes only) as *manual review candidates*, never scanned outside the scope gate.
  - **Step 6 —** Surface WAF classification and 403 handling in the report Recon Detail + Dashboard skip/failed table; test locally with a stub server returning origin-style and WAF-style 403s.
- **Feed-to-AI prompt:**
  ```text
  Implement task T03 from E:\WriteUp\UnderToW\todo-list.md. Improve WAF-aware triage: configurable httpx threads (default 15), random UA, WAF/403 classification distinguishing origin-403 from CDN/WAF blocks, recursive ffuf beneath origin-403 paths, opt-in --bypass-403 application-level checks (verb/header/path variants) graded as access-control findings, and report/Recon Detail display. Keep all hosts scope-gated against INSCOPE_domain.txt, preserve existing tests/behavior, and validate with a local stub server.
  ```

#### T04 — Content discovery lacks recursion, tech-specific wordlists, custom vocabulary, and alt-port web targets

- [ ] **Identified gap:** ffuf runs one time per host against `https://{host}/FUZZ` with only the bundled ~4900-entry wordlist, no recursion, no URL-vocabulary wordlist generation, no technology-targeted wordlists (Assetnote ASPX/PHP/Java/API routes), and no UA override; web checks also ignore web services found on non-80/443 ports.
- **TBHM reference:** §3.6 Content discovery (recursion under 401/403/301, pause/filter, custom wordlists from GAU/CeWL/wordlistgen, AssetNote tech-specific lists, walk→spider→brute force→history→mobile→params→recursive), §3.6 ffuf UA override `-H "User-Agent: <current Chrome UA>"`, §8.11, §7.5 wordlist inventory.
- **Code location:** `modules/web_discovery.py` `_run_ffuf_host()` and `_run_ffuf()`; `undertow.py` `--ffuf-wordlist` default; `modules/ports.py` nmap HTTP services not fed to web discovery; `CLAUDE.md` notes "Still open: web checks only use 80/443".
- **AI step-by-step:**
  - **Step 1 —** Add `--threads`/`--ffuf-rate` and a browser-like `-H "User-Agent: ..."` default for ffuf (configurable), and add `-recursion` + `-recursion-depth` (default off or opt-in `--ffuf-recursion`) with request caps.
  - **Step 2 —** Generate a per-engagement custom vocabulary wordlist from `Loot/gau.txt` + `Loot/katana.txt` URLs and crawled page words (stdlib tokenizer, no new dependency required; optional CeWL/wordlistgen if installed), write `dirbrute/words_from_target.txt`, and merge with the bundled list for a second ffuf pass or as chosen wordlist.
  - **Step 3 —** Add optional tech-specific wordlist directory support (`--tech-wordlist-dir PATH`) and map `framework_map.txt` stacks (PHP/ASP.NET/Java/API/WordPress etc.) to wordlist files if present; never bundle external lists without a license note.
  - **Step 4 —** Feed Stage 4's discovered HTTP(S) services (from `nmap/nmap.txt` / cached XML) into Stage 5 content discovery for in-scope hosts, with URL filtering and a per-service cap; ensure only in-scope IPs/hosts are touched.
  - **Step 5 —** Save raw ffuf responses or request metadata needed by T02's LinkFinder pass (temp dir cleaned up after indexing) and test against a local server with a nested 401/403 path and a custom UA check.
- **Feed-to-AI prompt:**
  ```text
  Implement task T04 from E:\WriteUp\UnderToW\todo-list.md. Extend Stage 5 content discovery: ffuf UA override and optional recursion with request caps, target-derived vocabulary wordlist merged with the bundled list, optional tech-specific wordlist mapping from framework_map.txt, and feeding Stage 4 HTTP(S) services on alt ports into ffuf for in-scope hosts only. Preserve Rule 1 per-tool named files, add tests with a local server, and report unrun/incomplete tools in run_status.
  ```

#### T05 — GitHub and source-code intelligence stops at subdomains

- [ ] **Identified gap:** `github-subdomains` runs with one token and is used only for subdomains; there is no repository/file search for target mentions, no 5-token rotation/merge, no clickable GitHub dork URL generator (`gh.sh` equivalent), and no dependency-confusion config-file grep / private package-name extraction. TruffleHog only scans downloaded JS/beautified JS, not public repos/files.
- **TBHM reference:** §2.3 "GitHub enumeration" (5 tokens, 5 runs union, grep repos/files, TruffleHog on repos/files, gh.sh keyword list, dependency-confusion dorks and config file list), §2.12 tips, §3.9 Dependency confusion, §8.17 (`trufflehog github --org target-org`).
- **Code location:** `modules/subdomains.py` `_run_github_subdomains()` (single `github_token`, `github-subdomains -d -t`), `undertow.py` `--github-token`, `.undertow.config` only `GITHUB_TOKEN`; no GitHub dork/source stage exists.
- **AI step-by-step:**
  - **Step 1 —** Support multiple GitHub tokens in `.undertow.config` (e.g. `GITHUB_TOKENS=comma,separated`; keep `GITHUB_TOKEN` backward compatible) and run `github-subdomains` once per token, union + dedupe results into `subdomain/github_subs.txt` (with Rule-1 raw per-token files in `RAW/`).
  - **Step 2 —** Add a passive-only `modules/github_osint.py` (new stage or part of Stage 1) that emits clickable GitHub search URLs for the target domain + keywords (`password`, `id_rsa`, `.npmrc`, `git-credentials`, `.env`, `docker-compose.yml`, etc.) to `subdomain/github_dorks.txt`; no scraping or aggressive API calls.
  - **Step 3 —** Using the GitHub search API with the configured token(s) (rate-limited, pagination-aware), collect repo/file URLs mentioning the target and write `subdomain/github_mentions.txt`; optionally run `trufflehog` on downloaded text files in a temp folder with clear provenance, masking secrets exactly like jsleak findings.
  - **Step 4 —** Add dependency-confusion signal extraction: scan any downloaded manifest/config files (`package.json`, `.npmrc`, `pip.conf`, `settings.xml`, `gradle.properties`, `pom.xml`, `Gemfile`, `Cargo.toml`, lockfiles) for private registry/scope/package name patterns and write `subdomain/dependency_confusion_candidates.txt` for manual review (candidates only, never auto-register packages).
  - **Step 5 —** Grade only high-confidence secret exposures through existing Stage 10 rules; list dork URLs and candidates in Recon Detail. Add toolcheck entry if a new binary is used; keep everything passive and key-configurable.
- **Feed-to-AI prompt:**
  ```text
  Implement task T05 from E:\WriteUp\UnderToW\todo-list.md. Extend GitHub intelligence: support multiple GitHub tokens in config with per-token github-subdomains runs merged/deduped, add a passive github_osint step producing clickable dork URLs (gh.sh style), rate-limited API search for repos/files mentioning the target with TruffleHog scanning of downloaded files, and dependency-confusion config/manifest candidates output for manual review. Keep secrets masked, respect scope rules, write per-tool named files, and add config/docs updates plus tests/mocks.
  ```

---

### P1 — Meaningful coverage and quality gaps

#### T06 — Subdomain enumeration lacks source depth, stats, resolver configuration, and modern permutation

- [ ] **Identified gap:** Stage 1 uses subscraper + subfinder `-all -silent` + urlscan + single-token github-subdomains; there is no BBOT, ShodanSubGo, openintel-subs, `subfinder -stats`, resolver list configuration, AlterX, or documented Chaos/Shodan/Netlas key setup guidance.
- **TBHM reference:** §1.4 Subfinder (`-all -stats`, provider config, Chaos/OpenIntel), BBOT, ShodanSubGo, OpenIntel; §2.2 benchmarks; §2.4 brute force/permutation (Trickest resolvers, puredns resolver list, AlterX/AltDNS); §9.1 tips 3–7.
- **Code location:** `modules/subdomains.py` `_run_subfinder()` (no `-stats`), `_run_bruteforce()` (no `-r resolvers`, only dnsgen), `run_stage1()`; `modules/toolcheck.py`; README install notes say puredns/dnsgen manual.
- **AI step-by-step:**
  - **Step 1 —** Add `-stats` to subfinder runs and save stderr/stats to `subdomain/subfinder_stats.txt` (or RAW) so dead sources/bad keys are visible; add a README/config note for `~/.config/subfinder/provider-config.yaml` keys.
  - **Step 2 —** Add optional `bbot` and `shosubgo` sources to Stage 1 behind graceful "not installed" skips (Rule 1 named files `bbot.txt`, `shosubgo.txt`), plus optional `openintel-subs` if a local `subs.db` path is configured (`--openintel-db`).
  - **Step 3 —** Add `--resolvers PATH` for puredns/dnsx and pass `-r resolvers` to puredns; document Trickest resolver list; keep DNS rate limits configurable and sane (TBHM notes dnsx 500 qps default).
  - **Step 4 —** Add AlterX (optional) as an alternative permutation generator alongside dnsgen, with identical scope/suffix filtering.
  - **Step 5 —** Ensure every source result still passes `_clean_subdomains()` suffix filtering and that skipped sources appear in `run_status.json` and the report's skipped/failed table.
- **Feed-to-AI prompt:**
  ```text
  Implement task T06 from E:\WriteUp\UnderToW\todo-list.md. Deepen Stage 1 subdomain enumeration: subfinder -stats captured per run, optional BBOT/ShodanSubGo/openintel-subs sources with graceful skip + Rule 1 named outputs, --resolvers support passed to puredns/dnsx with README guidance, and optional AlterX permutation alongside dnsgen. Keep suffix filtering and scope gate unchanged, update toolcheck/README, and verify skip states appear in run_status/report.
  ```

#### T07 — Deep archive collection (`waymore`) is documented as opt-in but never wired into the CLI

- [ ] **Identified gap:** `CLAUDE.md` says "waymore kept as opt-in `--deep-archive` only", but `undertow.py` and all modules have no `--deep-archive` flag and no waymore invocation; `gau` is the only archive source, missing Common Crawl, AlienVault OTX, URLScan history, GhostArchive, Intelligence X coverage TBHM highlights.
- **TBHM reference:** §3.6 historical sources (Waymore "best by far", queries Wayback, Common Crawl, AlienVault, URLScan, GhostArchive, Intelligence X), §1.5 link discovery, §7.6 archive sources.
- **Code location:** no `waymore` references anywhere in `undertow.py`/`modules/`; `modules/web_discovery.py` `_run_gau()` only. The documentation and implementation are out of sync.
- **AI step-by-step:**
  - **Step 1 —** Add `waymore` to `toolcheck.py` registry + installer and `CHECKED_TOOLS`; add `--deep-archive` CLI flag to `undertow.py`.
  - **Step 2 —** In `modules/web_discovery.py`, add `_run_waymore(inscope_file, Loot/waymore.txt, timeout)` gated on `--deep-archive`; merge into `Loot/urls.txt` with dedupe and scope filtering; keep its own named file per Rule 1.
  - **Step 3 —** Do the same for Stage 6 JS URL collection if `--deep-archive` is enabled (historical `.js` URLs are often the highest-value source), ensuring vendor filter still applies to the merged scan list but raw per-tool file stays unfiltered.
  - **Step 4 —** Update README/CLAUDE to match actual flags; test with waymore absent (clean skip) and mocked output.
- **Feed-to-AI prompt:**
  ```text
  Implement task T07 from E:\WriteUp\UnderToW\todo-list.md. Wire the documented but missing --deep-archive option: add waymore to toolcheck and CHECKED_TOOLS, run waymore in Stage 5 (Loot/waymore.txt) and optionally Stage 6 JS collection when the flag is set, merge deduped scope-filtered results into urls/all_js while preserving raw per-tool files, update docs, and test skip behavior when waymore is not installed.
  ```

#### T08 — 403/WAF origin discovery and WAF-bypass guidance for human testers are missing

- [ ] **Identified gap:** Stage 5 only outputs `403_subs.txt` / `nowaf_subs.txt`; there is no recorded decision guidance or candidate generation for origin discovery, WAF type per host, or safe WAF-safe defaults (15 threads, UA consistency, TLS fingerprint mismatch caveat).
- **TBHM reference:** §3.8 Origin discovery, stay under radar, redirects leak scope; Appendix A.2 Akamai origin leak headers, TLS fingerprint mismatch, CIDR accuracy; §2.5 decision rule.
- **Code location:** `modules/web_discovery.py` `_run_waf_403_split()`; report Recon Detail has no WAF section; `modules/knowledge.py` has no WAF fingerprint table.
- **AI step-by-step:**
  - **Step 1 —** Add `WAF_SIGNATURES` data to `modules/knowledge.py` (vendor, header/body indicators: Akamai, Cloudflare, F5, AWS WAF, Imperva/Incapsula, Sucuri, ModSecurity/NGINX) and a classifier used in Stage 2/5.
  - **Step 2 —** Write `subdomain/waf_map.txt` (`host -> vendor/block-type/signal`) and include it in Recon Detail + report stats.
  - **Step 3 —** Generate a `Loot/manual_bypass_notes.txt` section for 403/WAF hosts with TBHM-derived manual checks (origin hostname guesses, Akamai cache-key headers, NoMore403 categories, request padding concept) marked manual-review-only — no automated payloads by default.
  - **Step 4 —** Ensure all tool invocations that fan out use a configurable thread cap defaulting to 15 for httpx/ffuf where TBHM calls it WAF-safe (coordinate with T03); document that TLS fingerprint and UA must be consistent.
- **Feed-to-AI prompt:**
  ```text
  Implement task T08 from E:\WriteUp\UnderToW\todo-list.md. Add WAF fingerprinting signatures to knowledge.py and a classifier used in Stages 2/5 to write subdomain/waf_map.txt (vendor, block type, signal), surface it in Recon Detail, and generate a manual-review-only bypass/origin-discovery notes file per 403/WAF host based on TBHM guidance. Do not add automated bypass payloads here (T03 handles opt-in bypass checks), and keep thread defaults configurable with a WAF-safe default.
  ```

#### T09 — Parameter discovery lacks backup tooling, header/cookie candidates, and prioritized high-risk parameter lists

- [ ] **Identified gap:** Stage 6b uses arjun only, caps at 50 URLs/host and 10 per batch, and never treats custom headers/cookies as injection surfaces; TBHM emphasizes `id`/`user`/etc. IDOR-prone params, SUS/HUNT params, x8/ParamMiner, and header/cookie SQLi.
- **TBHM reference:** §3.6 parameter tools (Arjun, ParamMiner, x8), §3.9 XSS reflected parameters & IDOR parameter list, §3.9 SQLi ("most modern finds in custom headers/cookies"), §3.9 cached SUS parameters.
- **Code location:** `modules/parameters.py` (`URL_CAP_PER_HOST=50`, `BATCH_SIZE=10`, arjun-only); `wordlists/params.txt` (2000 names); `verify/sqli.py` tier 1–3 only tests URL params, not headers/cookies via request files.
- **AI step-by-step:**
  - **Step 1 —** Add optional x8 as a second parameter engine when installed (graceful skip, own `Loot/x8.txt`), keeping arjun as default.
  - **Step 2 —** Add a prioritized parameter knowledge list to `modules/knowledge.py` (IDOR-prone params from TBHM: `id,user,account,number,order,no,doc,key,email,group,profile,edit`; reflected-XSS-prone params: `q,s,search,id,lang,keyword,query,page,keywords,year,view,email,type`) and tag `Loot/params.txt` lines by priority for manual triage; keep gf categories unchanged.
  - **Step 3 —** Collect custom request header/cookie names seen on in-scope hosts (`security_headers.json` already captures cookie names; extend to non-standard request header hints) and add a manual-verification candidate file `Loot/header_cookie_candidates.txt` so header/cookie injection surfaces are not invisible.
  - **Step 4 —** Make URL cap/batch size CLI-configurable (`--param-url-cap`, `--param-batch`) with sane defaults and tests via mocked arjun.
- **Feed-to-AI prompt:**
  ```text
  Implement task T09 from E:\WriteUp\UnderToW\todo-list.md. Enhance Stage 6b: optional x8 engine with graceful skip and named output, TBHM-derived prioritized parameter knowledge in knowledge.py (IDOR/reflected-XSS lists) tagging params.txt, candidate extraction for custom header/cookie injection surfaces, and configurable URL-cap/batch CLI flags. Keep gf triage behavior and do not auto-exploit; add tests.
  ```

#### T10 — `verify/` covers only XSS and SQLi; the other gf candidate classes have no opt-in verifier

- [ ] **Identified gap:** `verify/` only has `xss.py` and `sqli.py`; the remaining `vuln_candidates/` classes (`lfi, ssrf, redirect, idor, rce, ssti, debug_logic`) have no opt-in verification path. Header/cookie SQLi testing, GraphQL introspection, blind XSS catcher notes, and WebSocket/cache-poisoning checklists are also absent.
- **TBHM reference:** §3.9 quick-hit classes (IDOR/MFLAC, SSRF incl. localhost port scan, XXE, file uploads, SQLi headers/cookies, dependency confusion, cache poisoning, WebSockets, open redirect/CSPT), §4.3 GraphQL introspection, §4.5 deserialization fingerprints, §4.7 file upload checklist, §8.18 GraphQL.
- **Code location:** `verify/` directory (only `common.py`, `xss.py`, `sqli.py`); `modules/parameters.py` writes 9 gf classes; `modules/knowledge.py` has SSTI matrix and deser fingerprints but no verifier consumes them.
- **AI step-by-step:**
  - **Step 1 —** Add `verify/ssrf.py` as opt-in checker: for candidate URL params, inject a controlled callback marker (user-supplied callback URL or local listener), test alternate localhost encodings from TBHM, and optionally port-probe localhost top ports *only* after explicit confirmation flag; same scope re-check and PoC HTML pattern as XSS/SQLi.
  - **Step 2 —** Add `verify/redirect.py` checking open-redirect candidate params with benign external-domain canaries and exact-marker reflection; confirmed only on reproducible redirect to marker host.
  - **Step 3 —** Add `verify/ssti.py` reusing `knowledge.SSTI_ENGINES` math-polyglot probes (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`, etc.) with deterministic expected-output confirmation and no RCE payloads by default.
  - **Step 4 —** Add `verify/lfi.py` with read-only file-path probes (e.g. traversal to a known-safe system file marker) and `verify/idor.py`/`verify/rce.py`/`verify/debug_logic.py` scaffolding only where safe, read-only confirmation is possible; keep every script requiring an explicit invocation on a completed engagement folder, never called by `run_pipeline()`.
  - **Step 5 —** Extend `verify/sqli.py` to test header/cookie injection from a request-file/candidate file (TBHM header/cookie SQLi), and add a GraphQL introspection check (manual-verification candidate or Stage 9 opt-in) writing `MISC/graphql.txt`.
  - **Step 6 —** Add report integration blocks matching the existing XSS/SQLi Active Verification tab pattern with definitive not-run / ran-no-confirmed / ran-confirmed states, and update CLAUDE.md.
- **Feed-to-AI prompt:**
  ```text
  Implement task T10 from E:\WriteUp\UnderToW\todo-list.md. Extend verify/ with opt-in, scope-rechecked, read-only verifiers for SSRF, open redirect, SSTI, and LFI following the input layout and confirmation discipline of verify/xss.py and verify/sqli.py (PoC HTML per finding, Loot/<class>_verification.{txt,json}, never called by the default pipeline). Also add header/cookie injection support to verify/sqli.py and a GraphQL introspection candidate/check, then wire report sections with definitive empty states.
  ```

#### T11 — Screenshot triage has no clustering/signal labels

- [ ] **Identified gap:** Stage 7 only captures EyeWitness screenshots + report; there is no first-pass httpx screenshot, no OCR/clustering (Eyeballer-style buckets: login pages, custom 404s, parked domains, default installs), no triage priority labels (SSO/VPN/admin/custom app), and no flagging of stale CSS / old copyright / custom 404 signals.
- **TBHM reference:** §2.6 Screenshot triage (HTTPX first pass, EyeWitness, Eyeballer, GoWitness, what to prioritize, signals worth clicking), §9.1 tip 15, §7.4.
- **Code location:** `modules/screenshots.py` (EyeWitness only); report `_screenshots()` just embeds images; no title/triage labels beyond `login_endpoints.txt`.
- **AI step-by-step:**
  - **Step 1 —** Add httpx `-screenshot` first pass if the installed httpx supports it, storing under `subdomain/screens/` with tool result recorded; keep EyeWitness as the main evidence capture.
  - **Step 2 —** Add a lightweight triage classifier over alive-host titles/status/headers/HTML (stdlib regex + heuristics) that tags hosts as `login`, `admin`, `vpn/citrix/ssl-vpn`, `webmail`, `api`, `custom-404`, `parked`, `default-install`, `old-copyright`, `password-protected` and writes `subdomain/triage_labels.txt`.
  - **Step 3 —** Optionally integrate Eyeballer if present (graceful skip) and surface its buckets; otherwise keep dependency-free native classifier.
  - **Step 4 —** In report, order screenshots by triage priority and display labels; ensure parked/redirect hosts are deprioritized but still available.
- **Feed-to-AI prompt:**
  ```text
  Implement task T11 from E:\WriteUp\UnderToW\todo-list.md. Add screenshot triage: optional httpx -screenshot first pass, a native stdlib classifier producing subdomain/triage_labels.txt (login/admin/VPN/webmail/api/custom-404/parked/default-install/old-copyright/basic-auth), optional Eyeballer integration when installed, and priority-ordered labelled screenshots in the report. Keep Rule 1 named files and graceful skips.
  ```

#### T12 — Report lacks CVSS, two-persona impact writing, reproducible artifacts, and detection handover

- [ ] **Identified gap:** Findings have severity + rationale, but no CVSS vector/score, no separate triager/developer impact text, no per-finding reproducible `curl` artifact (only verify PoCs for XSS/SQLi), no framework-specific remediation section, and no detection handover artifacts (YARA/Semgrep/OSQuery/DOMPurify config).
- **TBHM reference:** §1.3 Reporting (impact twice, reproducible artifact, pre-empt CVSS haggling, framework-specific remediation, hand over detection capability, point-in-time artifact), §9.1 tip 40.
- **Code location:** `modules/grading.py` `Finding` model; `report/generator_v2.py` + template; `verify/common.py` `POC_HTML_TEMPLATE` has description/impact for verified findings only; grep confirms no `cvss` anywhere.
- **AI step-by-step:**
  - **Step 1 —** Add optional `cvss_vector`/`cvss_score` fields to `Finding` (default blank unless confidently derivable from a small rule table for known finding types) and a standalone CVSS calculator helper; never invent a score for ambiguous version-disclosure entries.
  - **Step 2 —** Extend finding rendering with a "Reproduce" block: auto-generate a safe read-only `curl` for evidence-based findings (e.g. `.env`/`.git/HEAD`/exposed source-map URLs) using in-scope URLs only.
  - **Step 3 —** Add a "Remediation" field for graded finding types using existing `knowledge.py` framework profiles (e.g., Laravel APP_KEY rotation, Django DEBUG/secret key, Tomcat manager disable) and keep a fallback generic remediation.
  - **Step 4 —** Add opt-in detection-handover templates in the report appendix (e.g., generic YARA/Semgrep rule snippets for exposed-secret patterns and a DOMPurify/CSP note) clearly labelled as starting points, not tested signatures.
  - **Step 5 —** Update the report template/README; render-test all states with the example engagement copy.
- **Feed-to-AI prompt:**
  ```text
  Implement task T12 from E:\WriteUp\UnderToW\todo-list.md. Enhance reporting: optional CVSS vector/score on Finding with conservative rule mapping, reproducible read-only curl artifacts for evidence-based findings, framework-specific remediation text using knowledge.py profiles plus fallback, and a detection-handover appendix with clearly labelled starter YARA/Semgrep/DOMPurify notes. Never fabricate CVSS for ambiguous findings; render-test all report states.
  ```

#### T13 — AI/agent workflow lacks on-disk tickable checklists, command-level tool logs, and resume/checkpointing

- [ ] **Identified gap:** `run_status.json` records only skipped/failed/partial tools, not every tool invocation with exact argv, absolute binary path, duration, and order; there is no Markdown phase checklist with `- [ ]` items ticked on disk; `--scan` exists but there is no resume-from-stage-N / `.done` markers like the TBHM recon-toolkit.
- **TBHM reference:** §2.10 AI/agent workflow (Markdown checklists, on-disk ticks, log every tool call, absolute tool paths, bite-sized work), §3.13, §9.1 tips 34–39, §12.2–12.3 recon toolkit `.done` markers and `--from/--to`.
- **Code location:** `modules/runner.py` `run_tool`/`ToolResult`, `undertow.py` `_record_status()`, `modules/progress.py`; `Loot/manual_test_plan.txt` is per-stack only; no `.done` marker logic.
- **AI step-by-step:**
  - **Step 1 —** Upgrade `run_status.json` (or add `run_manifest.jsonl`) to log every subprocess invocation: tool, stage, exact argv (tokens redacted), resolved binary path, start/end timestamps, duration, return code, output path, error state.
  - **Step 2 —** Add `Loot/checklist.md` generated per engagement, mirroring the 11 stages + 6b + verify steps as `- [ ]` checkboxes, with each stage ticked/annotated and state recorded; regenerate/update as stages finish; include absolute paths to outputs.
  - **Step 3 —** Add per-stage `.done` marker files under a state dir only when a stage completes without fatal error, and add `--from-stage N` / `--to-stage N` (or `--resume`) support that safely skips completed stages while preserving the scope/report contract.
  - **Step 4 —** Mention in the report that the manifest/checklist prove order of operations; test interrupted run + resume on a tiny engagement fixture.
- **Feed-to-AI prompt:**
  ```text
  Implement task T13 from E:\WriteUp\UnderToW\todo-list.md. Add agent-auditability and resume support: log every subprocess invocation (argv with secrets redacted, resolved absolute binary path, timestamps, duration, exit code, output, state) to run_manifest.jsonl, generate an on-disk tickable Loot/checklist.md per engagement, and add .done markers plus --from-stage/--to-stage or --resume to safely skip completed stages. Preserve scope gate behavior and validate with an interrupted-run test.
  ```

#### T14 — Authenticated/account-based testing has no opt-in path

- [ ] **Identified gap:** UNDERTOW sends only unauthenticated traffic; TBHM repeatedly emphasizes that most valuable functionality sits behind authentication (account creation, role mapping, authenticated crawl/JS, header/cookie injection).
- **TBHM reference:** §0 rule 6–8, §2.12 "Authenticate on targets when possible", §3.2 iceberg, §3.5 heat mapping (gated features), §3.9 IDOR role maps.
- **Code location:** `README.md` "What it does not do"; Stage 5 katana/ffuf, Stage 6 JS, Stage 6b arjun, screenshot tools have no cookie/header injection.
- **AI step-by-step:**
  - **Step 1 —** Add opt-in `--auth-cookie-file PATH` and `--auth-header "Name: Value"` flags (never default, never stored in report in plaintext; redact values in logs/outputs) applied only to in-scope hosts.
  - **Step 2 —** Pass auth headers/cookies to katana/httpx/whatweb/ffuf/arjun/js fetching where safe; keep scope filtering before every request; add an explicit warning that authenticated findings belong to the client's auth scope.
  - **Step 3 —** Add an `AUTHENTICATED` marker in report/recon detail so unauthenticated vs authenticated coverage is unambiguous, and document a manual role-map intake file (`Loot/role_map.txt` template) for IDOR/authz manual testing per TBHM.
  - **Step 4 —** Ensure default behavior remains identical and tests cover header injection redaction.
- **Feed-to-AI prompt:**
  ```text
  Implement task T14 from E:\WriteUp\UnderToW\todo-list.md. Add opt-in authenticated testing: --auth-cookie-file and --auth-header flags (redacted in all logs/reports), propagate auth only to in-scope hosts in crawl/probe/ffuf/arjun/JS stages, mark authenticated coverage clearly in the report, and add a manual role-map template. Default unauthenticated behavior must remain unchanged; document the authorization caveat.
  ```

#### T15 — Dependency-hygiene and retired-library checks are only first-party banner/version based

- [ ] **Identified gap:** Outdated JS library detection covers only first-party-hosted banner/name versions (`knowledge.JS_LIBRARIES`); there is no `npm audit`/`yarn audit`/Retire.js-style known-vuln mapping for package manifests found on targets, and CDN-hosted copies are not checked.
- **TBHM reference:** §3.7 secrets and code (`NPM Audit / Yarn Audit`, Retire.js), §3.10 automated vulnerability discovery (Retire.js), §4.1 framework cheatsheet, §3.9 dependency confusion.
- **Code location:** `modules/js_analysis.py` `_check_libraries()`; `modules/knowledge.py` `JS_LIBRARIES`; `README.md` notes CDN-hosted copies not checked.
- **AI step-by-step:**
  - **Step 1 —** If Stage 5/ffuf or Stage 6 finds in-scope `package.json`/`package-lock.json`/`yarn.lock`/`composer.lock`/`requirements.txt`, download them (scope-checked) and map known-vulnerable versions via a small curated `knowledge.py` table or optional Retire.js/`npm audit` invocation.
  - **Step 2 —** Write `JS/dependency_intel.txt` with source URL and version evidence; grade only when version evidence is exact and table has a known-vuln mapping, else manual-review candidate.
  - **Step 3 —** Optionally parse CDN library URLs (CDNJS/unpkg/jsdelivr) observed in pages/JS for version banners and add to `js_libraries.txt` inventory (report only, grade low); keep the existing vendor filter for secret scanning unchanged so CDN code still isn't scanned for secrets.
- **Feed-to-AI prompt:**
  ```text
  Implement task T15 from E:\WriteUp\UnderToW\todo-list.md. Extend dependency hygiene: detect/download in-scope package manifests/lockfiles found during recon, run optional npm/yarn/Retire-style checks or a curated knowledge.py known-vulnerable version table, write JS/dependency_intel.txt with exact evidence, and optionally inventory CDN-hosted library versions without scanning vendor code for secrets. Keep findings conservative (manual review unless exact match).
  ```

#### T16 — Framework coverage in `knowledge.py` is strong but missing TBHM config-leak/SSTI/deser/dangerous-endpoint data points

- [ ] **Identified gap:** Framework fingerprints/profiles exist, but the TBHM cheatsheet's broader config-leak paths, SSTI polyglot/engine matrix, deserialization formats, dangerous endpoint manifest, and framework CVE quick-reference are only partially represented; some TBHM paths (e.g. Next.js `.next/BUILD_ID`, Rails `rails/info/routes`, Django `__debug__`, FastAPI `/openapi.json`, GraphQL endpoints, CI/CD files, IaC/cloud creds) should be verified against the bundled wordlist and grading manifest.
- **TBHM reference:** §4 Framework cheatsheet (4.1–4.7), §6 Quick Hits categorical list, §3.9 file upload checklist.
- **Code location:** `modules/knowledge.py` (manifest/profiles/SSTI/deser/unsupported tables), `wordlists/wordlist.txt` (~4910 entries), `modules/grading.py` `_grade_ffuf`.
- **AI step-by-step:**
  - **Step 1 —** Diff `wordlists/wordlist.txt` against TBHM §4.3 + §6 path categories (env variants, VCS, CI/CD configs, containers/IaC, package managers, backups, IDE artifacts, source maps, API docs/GraphQL, admin, Spring actuator, Laravel, Django/Rails, Next.js, Node/PM2, server status, logs, health, SSH/certs, web server config, CMS, search/DB consoles, exposed dirs) and add missing high-signal entries with a comment noting the TBHM source.
  - **Step 2 —** Cross-check dangerous-path manifest entries in `knowledge.py` against TBHM §4.6 (Tomcat, WebLogic/Werkzeug, ColdFusion, Go pprof, Symfony profiler, Laravel telescope/debugbar, Django debug, Spring actuator/jolokia, ASP.NET hangfire, metrics, API docs, GraphQL, FastAPI, source maps, upload/SSRF routes) and add missing ones with framework-conditional severity overrides.
  - **Step 3 —** Expand SSTI engine matrix with TBHM §4.4 rows if any are missing (Smarty, Underscore/Lodash, Razor, Thymeleaf selection) and keep it confirmation-plan only (no exploitation).
  - **Step 4 —** Add TBHM §4.5 deserialization formats to `DESER_COOKIE_FORMATS` if any fingerprint is missing (XStream/Jackson markers, YAML unsafe markers, Ruby YAML/Marshal, Node `_$$ND_FUNC$$_`) and unit-test the fingerprint matcher.
  - **Step 5 —** Re-run Stage 10 against the example engagement fixture to ensure no regressions in existing severities/rationale expectations.
- **Feed-to-AI prompt:**
  ```text
  Implement task T16 from E:\WriteUp\UnderToW\todo-list.md. Cross-check wordlists/wordlist.txt, knowledge.py dangerous-path manifest, SSTI engine matrix, and deserialization fingerprints against TBHM sections 4.3-4.6 and 6; add missing high-signal paths/profiles with source comments, keep grading conservative and framework-conditional, add unit checks for the fingerprint matcher, and validate against the example engagement fixture with no regressions.
  ```

---

### P2 — Optional, polish, or hygiene gaps

#### T17 — Cloud/certificate checks within existing scope boundaries can add value

- [ ] **Identified gap:** Stage 8 is cloud_enum + public S3 check only; there is no certificate scan over client-provided in-scope CIDRs (no expansion), no cloud provider range cross-check, and no non-S3 bucket exposure check beyond cloud_enum URLs.
- **TBHM reference:** §1.4 certificate/cloud intelligence (caduceus over provided ranges only; K4Jager/AWS ranges reference), §8.8, §7.2.
- **Code location:** `modules/cloud_assets.py`; no cert scanner module.
- **AI step-by-step:**
  - **Step 1 —** Add optional `--cert-scan` for **in-scope `scope.txt` CIDR ranges only** (reusing existing `MAX_PTR_HOSTS_PER_NET`-style cap) using `caduceus` if installed, writing `MISC/cert_scan.txt`; do not accept external ASN ranges or expand beyond `scope.txt`.
  - **Step 2 —** Cross-check discovered hostnames against `scope` rules before anything downstream uses them; treat resulting hostnames as *candidates requiring client scope confirmation*, never auto-promoted.
  - **Step 3 —** Optionally improve Stage 8 native bucket checks for GCS/Azure public listing parity with the existing S3 check; keep keyword requirement unchanged.
- **Feed-to-AI prompt:**
  ```text
  Implement task T17 from E:\WriteUp\UnderToW\todo-list.md. Add optional certificate scanning restricted strictly to IP ranges already present in scope.txt (with caps), writing MISC/cert_scan.txt and treating discovered hostnames as scope-confirmation candidates only, plus optional GCS/Azure public-listing parity in Stage 8. No scope expansion, no external ASN/WHOIS input, preserve Rule 1 and skip states.
  ```

#### T18 — Tool registry / docs drift and dead entries

- [ ] **Identified gap:** `undertow.py` `CHECKED_TOOLS` lists `grepcidr` though `modules/scope.py` uses stdlib `ipaddress`; `modules/toolcheck.py` registers `gobuster` and `whois` though neither is called by the real pipeline; `CLAUDE.md` mentions `--deep-archive`/waymore that do not exist; `CLAUDE.md` also notes the old `-D` pre-step is gone, and older notes may still reference it.
- **TBHM reference:** not a TBHM gap, but TBHM's "full-path every tool / know which tool actually ran" principle (§2.10) makes accurate registry/logging matter for agent and human trust.
- **Code location:** `undertow.py` `CHECKED_TOOLS`; `modules/toolcheck.py` `TOOLS`; `CLAUDE.md`; `README.md`.
- **AI step-by-step:**
  - **Step 1 —** Audit every registry entry against actual `subprocess`/`runner.have("...")` usage; remove or clearly mark legacy-only entries; add missing tools introduced by tasks T01–T17.
  - **Step 2 —** Update CLI `EPILOG`, README, CLAUDE docs to match implemented flags; either implement `--deep-archive` (T07) or remove the claim.
  - **Step 3 —** Add a small test/check script that fails if a `CHECKED_TOOLS` entry has no corresponding code reference, or at least prints registry vs usage report in `--check-tools`.
- **Feed-to-AI prompt:**
  ```text
  Implement task T18 from E:\WriteUp\UnderToW\todo-list.md. Audit CHECKED_TOOLS, toolcheck TOOLS, CLI epilog, README, and CLAUDE.md against actual code usage; remove or annotate unused grepcidr/gobuster/whois entries, reconcile --deep-archive/waymore documentation with implementation, and add a registry-vs-usage report or test. Keep all existing tool-check output format intact.
  ```

#### T19 — No test suite, lint, or CI

- [ ] **Identified gap:** `CLAUDE.md` states no tests/lint/CI exist; every gap above (and the existing verifier modules) would benefit from offline local-server tests and syntax/lint checks — TBHM's agent lessons stress on-disk checklists and verification because agents skip/lie.
- **TBHM reference:** §2.10 agent lessons, §3.13, §9.1 tip 34.
- **Code location:** repository has no `tests/`, no `pyproject.toml`/ruff config, no `.github/workflows`.
- **AI step-by-step:**
  - **Step 1 —** Add a `tests/` directory using stdlib `unittest` (or pytest if already a dependency) covering scope gating, grading ordering, module parsing helpers, and each verifier's refusal paths.
  - **Step 2 —** Add a local `http.server` harness fixture for XSS/SQLi/redirect/SSTI tests, mirroring the offline-validation notes in `CLAUDE.md`.
  - **Step 3 —** Add a minimal lint step (ruff/flake8 if available, otherwise `python -m compileall` + basic checks) and a CI workflow running tests on push/PR; do not add heavy dependencies to `requirements.txt` without justification.
- **Feed-to-AI prompt:**
  ```text
  Implement task T19 from E:\WriteUp\UnderToW\todo-list.md. Add a lightweight test suite (stdlib unittest preferred) with offline local-http-server fixtures for scope gating, grading order, parsing, and verifier refusal paths; add a minimal lint/compile check and a GitHub Actions workflow. Avoid new runtime dependencies and do not weaken existing behavior.
  ```

#### T20 — Misc TBHM-adjacent optional ideas (only if product scope allows)

- [ ] **Identified gap / opportunity:** Several TBHM items are useful but intentionally outside the current default rules or require new product decisions: mobile APK analysis (APKLeaks/apktool), WordPress/API schema deep checks, custom Nuclei template generation workflow, blind-XSS self-hosted catcher integration, WebSocket/cache-poisoning/CSPT manual checklists, and a local-model/privacy note in docs.
- **TBHM reference:** §3.6 mobile, §3.7 JS Scout/JXScout, §3.8, §3.9 blind XSS/WebSockets/cache poisoning/CSPT, §3.10 custom templates, §3.15/§3.16.
- **Code location:** not implemented; `docs/workflow_v2.html` is older spec; `report` has a manual checklist section via `_focus_areas()`/`manual_test_plan.txt`.
- **AI step-by-step:**
  - **Step 1 —** Extend `knowledge.py` manual test plan entries with WebSocket, cache-poisoning, CSPT, blind-XSS, and file-upload checklist summaries from TBHM §3.9/§4.7 so the report's manual checklist covers them.
  - **Step 2 —** Document in README that APK/mobile and third-party API/cloud checks are out of scope by design unless added later; note local-model option for sensitive client data per TBHM §2.10.
  - **Step 3 —** Do not add any of these to default scanning without explicit opt-in flags and rule updates in CLAUDE.md.
- **Feed-to-AI prompt:**
  ```text
  Implement task T20 from E:\WriteUp\UnderToW\todo-list.md. Add TBHM manual-checklist coverage in knowledge.py for WebSocket, cache poisoning, CSPT, blind XSS, and file uploads (manual guidance only), document out-of-scope items and local-model privacy note in README, and do not add new default scanning behavior without explicit opt-in flags.
  ```

---

## 4. Suggested implementation order (checklist)

- [ ] **Phase A (highest ROI, no rule changes):** T01 change monitoring → T02 jsluice/JS extraction → T03 WAF/403 + threads/UA → T04 content-discovery depth → T07 wire `--deep-archive`.
- [ ] **Phase B (recon depth):** T06 subdomain sources/stats/resolvers → T05 GitHub/dependency-confusion intel → T08 WAF map/notes → T09 parameter upgrades → T11 screenshot triage.
- [ ] **Phase C (verification & reporting):** T10 remaining opt-in verifiers → T12 CVSS/personas/curl/remediation/detection → T13 manifest/checklist/resume → T14 opt-in auth.
- [ ] **Phase D (polish & safety net):** T15 dependency hygiene → T16 knowledge/wordlist sync → T17 in-scope cert scan → T18 registry/docs hygiene → T19 tests/CI → T20 checklist/out-of-scope docs.

---

## 5. Guardrails block (paste with every AI task)

```text
Project guardrails (from E:\WriteUp\UnderToW\CLAUDE.md — do not violate):
1. One named output file per tool that actually runs; never fold one tool's output into another's file; only write an output file when the tool ran.
2. Hard scope gate: everything after Stage 3 reads only subdomain/INSCOPE_domain.txt and subdomain/INSCOPE_subdomain_ip.txt. Never read OUT_OF_SCOPE_domain.txt downstream. Exclusions always win. Never expand scope (no ASN/BGP, reverse-WHOIS, acquisitions, reverse-DMARC, tenant/cloud-range scraping).
3. No credential/password spraying, no automated exploitation or attack payloads in the default pipeline, no auto-confirming vuln_candidates; manual verification only. Opt-in verify/ scripts must stay outside run_pipeline() and never feed the Attack Vectors tab.
4. Keep the 8 fixed vtype slots (secret/misconfig/takeover/outdated/tls/access/injection/network); do not add a 9th.
5. Preserve Rule 1 per-tool files, StageResult/ToolResult skip reporting, run_status.json, and definitive empty-state report wording.
6. Do not commit secrets or client data; redact token values in logs.
7. Keep changes consistent with existing module style (Python stdlib + requests; subprocess wrappers in modules/runner.py), show a plan before editing, implement only the requested task, and add/execute an offline local test where possible.
```

---

## 6. AI handoff summary prompt (for starting a session)

```text
Read E:\WriteUp\UnderToW\CLAUDE.md and E:\WriteUp\UnderToW\todo-list.md first. Then follow the task list in priority order (start with T01 unless I name another task). For each task: propose a short implementation plan, touch only the files needed, preserve every guardrail in section 5, write a unit/offline test where practical, run a syntax check, and summarize the changed files, how the new behavior was validated, and any remaining manual steps. Do not implement any item from section 2 unless I explicitly ask for a project-rule change.
```
