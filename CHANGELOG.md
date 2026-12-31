# Changelog

All notable changes to UNDERTOW are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.6] - 2026-12-30

### Added

- **Active verification suite (`verify/`)** covering ten vulnerability classes:
  XSS (reflected + DOM + opt-in stored), SQLi, LFI/path traversal, SSRF, SSTI,
  open redirect (HTTP + DOM), IDOR / broken access control, command injection,
  debug surfaces, and GraphQL API abuse. Every class confirms only on hard,
  reproducible evidence (reproduced signatures, distinct object data, real
  browser execution, evaluated canaries) — never a bare 200.
  Outputs per class: `Loot/verification/<class>/<class>_verification.json/.txt`,
  a combined self-contained `all_findings.html`, and per-finding `poc.html`
  (+ screenshot where applicable) folders.
- **Opt-in `--verify` full-chain flag**: after the pipeline (or `--recon-only`
  / `--scan`), runs every `verify/` class against the engagement folder and
  re-renders `report.html` with the Active Verification tab populated.
  `--verify-cookie` / `--verify-header` supply an authenticated session to
  the verifiers that accept auth; `--verify-slow` enables sleep-based tiers.
  Off by default — the default run never fires exploit payloads.
- **x8 parameter discovery** as the preferred Stage 6b brute-forcer (arjun
  kept as fallback), with a `cargo` installer entry in `--check-tools` and
  `~/.cargo/bin` added to the tool PATH.
- **OpenAPI POST/PUT/PATCH harvest** in Stage 6b: declared POST endpoints
  join the parameter brute-force pool (previously only GET/query parameters
  were harvested).
- **JS → page attribution** for Stage 6b: parameter names collected from a
  JavaScript file are attributed to the page that loads the script instead of
  the `.js` URL itself.
- **Dedicated engagements root** (`engagements/`, overridable via
  `ENGAGEMENTS_DIR` in `.undertow.config` or `UNDERTOW_ENGAGEMENTS_DIR`):
  engagement folders no longer land in the repository root. `--scan` and the
  dashboard still discover legacy folders in the repo root.
- **Report + dashboard integration** for every verification class, with
  matching Active Verification blocks, review lists and dashboard panels.
- **Stage 5 merged-pool filter**: the URL pool is restricted to valid in-scope
  URLs on confirmed-reachable host/port pairs, so archive noise can no longer
  swamp downstream parameter discovery and verification candidates.
- **XSS verification**: content-type-aware classification (reflections in
  non-HTML responses such as `application/json` are never confirmed as XSS),
  a DOM-XSS tier using a shared headless-Chromium session (marker alerts +
  fragment pass), and an opt-in stored-XSS pass (`--stored`, with
  `--cookie` / `--header` for authenticated forms).

### Changed

- README and a new public architecture guide (`CLAUDE.md`).
- `--check-tools` registry updated for x8 and the current tool set.

### Fixed

- SQLi error-tier control probe no longer false-blocks numeric-context
  parameters (`NONQUOTE_CONTROL` is a SQL-neutral whitespace suffix).
- SSRF verification scrubs the payload echo from responses before matching
  cloud-metadata signatures, and requires a GCP-specific content key.
- RCE markers are built in-shell from quoted fragments, so payload echo /
  error-message token quoting cannot false-positive.
- IDOR object-swap ignores "not found" pages (full response body scanned).
- Redirect DOM tier checks the marker in the URL path, not the query string,
  and replaces the candidate's phase-1 row instead of duplicating it.
- EyeWitness runs with its output directory as working directory, so its
  `parsed_xml*.txt` files stay inside the engagement folder.
- Stage 7 / Stage 6b / Stage 5 crash-isolation fixes across verification and
  discovery runs.

### Removed

- Dev-only artifacts from the published tree: `todo-list.md`, internal design
  mock documents, tracked example output fixtures, and legacy unused modules
  (`modules/dns_info.py`, `modules/whois_info.py`, `report/generator.py` and
  the old single-page report template).
