#!/usr/bin/env python3
"""UNDERTOW — recon automation for authorized external pentest engagements.

CLI entrypoint. A real run against a target auto-creates the engagement
directory and populates it in the same command — scaffold-then-populate, no
separate -D pre-step. Named "{client_name}_{YYYYMMDD}" when -C/--client-name
is given (the expected real-engagement usage), falling back to the bare
target domain if it isn't.
"""
import argparse
import json
import re
import sys
from datetime import datetime
from pathlib import Path

from modules import attack_surface, cloud_assets, config, grading, http_probe, js_analysis, parameters, ports, scope, screenshots, scope_gate, service_checks, setup, subdomains, toolcheck, web_discovery
from report.generator_v2 import render_report_v2
from modules.runner import StageResult, ToolResult, read_lines, write_lines
from modules.progress import PipelineProgress

VERSION = "1.6"

BANNER = r"""
   __  ___   ______  __________  __________ _       __
  / / / / | / / __ \/ ____/ __ \/_  __/ __ \ |     / /
 / / / /  |/ / / / / __/ / /_/ / / / / / / / | /| / /
/ /_/ / /|  / /_/ / /___/ _, _/ / / / /_/ /| |/ |/ /
\____/_/ |_/_____/_____/_/ |_| /_/  \____/ |__/|__/
"""


def print_banner() -> None:
    color, reset = ("\033[36m", "\033[0m") if sys.stdout.isatty() else ("", "")
    print(f"{color}{BANNER}{reset}")
    print(f"  recon automation for authorized external pentest engagements  ·  v{VERSION}\n")


EPILOG = """\
examples:
  # Stage 0 — check required tools, install anything missing
  undertow --check-tools --install

  # Full run, client already handed over scope files
  undertow example.com -S scope.txt -WS web_scope.txt -OS out-of-scope.txt -C "Acme Corp"

  # No scope files at all — a bare root domain is enough (writes it into web_scope.txt)
  undertow example.com -MD example.com -C "Acme Corp"

  # Recon only (Stages 1-8), service checks later with --scan
  undertow example.com -MD example.com --recon-only

  # Full chain with active verification (opt-in: sends exploit payloads;
  # --verify-cookie supplies an authenticated session for the authed tiers)
  undertow example.com -MD example.com -C "Acme Corp" --verify \\
      --verify-cookie "session=..."

  # Rerun only the service checks + report on an earlier run
  undertow example.com --scan

  # Opt-in extras: permutation bruteforce, active vuln templates, semgrep on JS
  undertow example.com -MD example.com -C "Acme Corp" \\
      --wordlist /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt \\
      --vuln-scan --js-semgrep

notes:
  - At least one of -S / -WS / -MD is required — there is no scope to gate on otherwise.
  - Everything from Stage 4 onward reads only INSCOPE_domain.txt / INSCOPE_subdomain_ip.txt;
    OUT_OF_SCOPE_domain.txt is an audit record, never read again downstream.
  - --vuln-scan, --js-semgrep and --verify are intrusive/active — opt-in, never default.
    --verify runs every verify/ class after the pipeline and refreshes report.html.
  - The engagement folder is named "{client_name}_{YYYYMMDD}" when -C is given, otherwise
    just the target domain, and is created under engagements/ (see --help / CLAUDE.md;
    override with ENGAGEMENTS_DIR in .undertow.config or UNDERTOW_ENGAGEMENTS_DIR).

  Full pipeline spec: docs/workflow_v2.html  ·  design notes: CLAUDE.md
"""

CHECKED_TOOLS = [
    "subfinder", "httpx", "whatweb", "dnsx", "grepcidr", "cariddi", "subscraper",
    "naabu", "nmap", "smap", "shodan",
    "katana", "gau", "gf", "gf-patterns", "x8", "ffuf", "github-subdomains",
    "jsleak", "trufflehog", "nuclei", "semgrep", "js-beautify",
    "eyewitness", "cloud_enum",
    "wpscan", "wpscan-db", "sslscan", "testssl.sh", "ssh-audit", "ike-scan", "subzy", "socialhunter", "nikto",
]


def _scope_input_errors(args) -> list[str]:
    """Every problem with the scope inputs. A missing file or an unreadable line
    would otherwise be skipped silently, which for -OS means scanning a target
    the client excluded."""
    either = lambda e: scope.is_network_entry(e) or scope.is_hostname_entry(e)
    checks = (
        ("-S", args.scope_file, scope.is_network_entry, "IP or CIDR"),
        ("-WS", args.web_scope_file, lambda e: scope.is_hostname_entry(e) and not scope.is_network_entry(e), "domain"),
        ("-OS", args.out_of_scope_file, either, "IP, CIDR or domain"),
    )
    errors = []
    for flag, path, valid, expected in checks:
        if path is None:
            continue
        if not Path(path).is_file():
            errors.append(f"{flag}: file not found: {path}")
            continue
        entries = read_lines(Path(path))
        if not entries:
            errors.append(f"{flag}: no entries in {path}")
        errors.extend(f"{flag}: not a valid {expected}: {e!r}" for e in entries if not valid(e))
    if args.md_domain is not None and not scope.is_hostname_entry(args.md_domain.strip()):
        errors.append(f"-MD: not a valid domain: {args.md_domain!r}")
    return errors


def _apply_scope_inputs(root: Path, args) -> None:
    """Write this run's -S/-WS/-MD into scope.txt/web_scope.txt and add -OS to
    out-of-scope.txt. Per rule 3, this never *expands* scope.

    Scope files are replaced, so a corrected scope takes effect on a rerun (the
    previous file is kept as .bak). Exclusions only ever accumulate.
    """
    web = read_lines(Path(args.web_scope_file)) if args.web_scope_file else []
    if args.md_domain:
        web.append(args.md_domain.strip().lower())
    nets = read_lines(Path(args.scope_file)) if args.scope_file else []

    for name, entries in (("scope.txt", nets), ("web_scope.txt", web)):
        dest = root / name
        previous = read_lines(dest)
        new = sorted(set(entries))
        if previous and sorted(set(previous)) != new:
            backup = dest.with_name(name + ".bak")
            backup.write_bytes(dest.read_bytes())
            print(f"[!] {name} replaced with this run's input; previous version saved as {backup.name}")
        write_lines(dest, new)

    if args.out_of_scope_file:
        dest = root / "out-of-scope.txt"
        write_lines(dest, sorted(set(read_lines(dest)) | set(read_lines(Path(args.out_of_scope_file)))))


def _record_status(root: Path, stage: StageResult) -> None:
    """Keep every skipped/failed/partial tool for the report, so a check that
    never ran can't read as a clean result."""
    path = root / "run_status.json"
    try:
        status = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        status = {}
    rows = []
    for t in stage.tools:
        if not t.ran:
            rows.append({"tool": t.tool, "state": "skipped", "reason": t.error or ""})
        elif t.error:
            rows.append({"tool": t.tool, "state": "partial" if t.outfile else "failed", "reason": t.error})
    status[stage.stage] = rows
    path.write_text(json.dumps(status, indent=2), encoding="utf-8")


def _print_stage(stage: StageResult, root: Path) -> None:
    _record_status(root, stage)
    print(f"\n[*] {stage.stage}")
    for t in stage.tools:
        if not t.ran:
            print(f"    [SKIP] {t.tool:<18} {t.error}")
        elif t.error and not t.outfile:
            print(f"    [FAIL] {t.tool:<18} {t.error}")
        elif t.error:
            print(f"    [PARTIAL] {t.tool:<15} {t.lines} line(s) -> {t.outfile} ({t.error})")
        else:
            print(f"    [OK]   {t.tool:<18} {t.lines} line(s) -> {t.outfile}")


def run_pipeline(target: str, root: Path, args) -> None:
    progress = PipelineProgress(total_stages=12 if args.recon_only else 13)
    progress.instrument_subprocess()

    with progress.stage("Stage 1 — subdomain enumeration"):
        stage1 = subdomains.run_stage1(
            target,
            root,
            timeout=args.timeout,
            github_token=args.github_token,
            wordlist=Path(args.wordlist) if args.wordlist else None,
        )
    _print_stage(stage1, root)

    with progress.stage("Stage 2 — alive-host probe (httpx)"):
        stage2 = http_probe.run_stage2(
            stage1.outputs["all_domain"], root, timeout=args.timeout,
            extra_ports=args.extra_ports or "",
        )
    _print_stage(stage2, root)

    if "alive_domain" not in stage2.outputs:
        print("\n[!] Stage 2 produced no alive_domain.txt — stopping before the scope gate.")
        print(f"    {progress.summary()}")
        return

    with progress.stage("Stage 3 — scope gate (dnsx/grepcidr)"):
        stage3 = scope_gate.run_stage3(stage2.outputs["alive_domain"], root)
    _print_stage(stage3, root)

    if "inscope_subdomain_ip" not in stage3.outputs:
        print(f"\n[!] {stage3.tools[-1].error if stage3.tools else 'scope gate did not run'} — stopping here.")
        print(f"    {progress.summary()}")
        return

    print(
        f"\n[+] Scope gate locked: {stage3.tools[-1].lines} in-scope host(s) in "
        f"{root / 'subdomain' / 'INSCOPE_domain.txt'}"
    )
    print(f"    {progress.summary()}")

    with progress.stage("Stage 4 — port+service scanning"):
        stage4_ports = ports.DEFAULT_PORTS + (f",{args.extra_ports}" if args.extra_ports else "")
        stage4 = ports.run_stage4(
            stage3.outputs["inscope_subdomain_ip"], root,
            timeout=args.timeout, shodan_use_cli=args.shodan_use_cli, ports=stage4_ports,
        )
    _print_stage(stage4, root)

    with progress.stage("Stage 5 — web/URL discovery"):
        stage5 = web_discovery.run_stage5(
            stage3.outputs["inscope_domain"], root,
            timeout=args.timeout, ffuf_wordlist=Path(args.ffuf_wordlist) if args.ffuf_wordlist else None,
            extra_ports=args.extra_ports or "",
        )
    _print_stage(stage5, root)

    with progress.stage("Stage 6 — JS analysis"):
        stage6 = js_analysis.run_stage6(
            stage3.outputs["inscope_domain"], root,
            timeout=args.timeout, vuln_scan=args.vuln_scan, js_semgrep=args.js_semgrep,
            extra_ports=args.extra_ports or "",
        )
    _print_stage(stage6, root)

    with progress.stage("Stage 6b — parameter discovery"):
        stage6b = parameters.run_stage6b(stage3.outputs["inscope_domain"], root, timeout=args.timeout)
    _print_stage(stage6b, root)

    with progress.stage("Stage 6c — attack surface mapping"):
        # attack_surface's timeout is a single request's own timeout, not a
        # subprocess budget like the other stages' args.timeout — capped
        # low on purpose (one anonymous GET per endpoint, up to 75 of them).
        stage6c = attack_surface.run_stage6c(root, timeout=min(args.timeout, 15))
    _print_stage(stage6c, root)

    with progress.stage("Stage 7 — screenshots (EyeWitness)"):
        stage7 = screenshots.run_stage7(stage3.outputs["inscope_domain"], root, timeout=args.timeout)
    _print_stage(stage7, root)

    with progress.stage("Stage 8 — cloud asset enumeration"):
        stage8 = cloud_assets.run_stage8(args.cloud_keyword, root, timeout=args.timeout)
    _print_stage(stage8, root)

    if args.recon_only:
        _record_status(root, StageResult(stage="Stage 9 \u2014 Service / Vulnerability Checks", tools=[
            ToolResult(tool="whole stage", ran=False, error="not run (--recon-only)")]))
        _grade_and_report(target, root, args, progress)
        return

    _run_checks_and_report(
        target, root, args, progress,
        stage3.outputs["inscope_domain"], stage3.outputs["inscope_subdomain_ip"],
    )


def _run_checks_and_report(target: str, root: Path, args, progress, inscope_domain: Path, inscope_ip: Path) -> None:
    """Stage 9, then grading and the report."""
    with progress.stage("Stage 9 — service/vulnerability checks"):
        stage9 = service_checks.run_stage9(
            inscope_domain, inscope_ip, root,
            timeout=args.timeout, vuln_scan=args.vuln_scan, wpscan_api_token=args.wpscan_api_token,
        )
    _print_stage(stage9, root)
    _grade_and_report(target, root, args, progress)


def _grade_and_report(target: str, root: Path, args, progress) -> None:
    """Stages 10-11. Reads result files only, sends no traffic."""
    with progress.stage("Stage 10 — grading / attack-vector scoring"):
        stage10 = grading.run_stage10(root, vuln_scan=args.vuln_scan)
    findings = stage10
    print(f"\n[*] Stage 10 — Grading / Attack Vector Scoring")
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = ", ".join(f"{counts.get(s, 0)} {s}" for s in ("critical", "high", "medium", "low", "info"))
    print(f"    {len(findings)} finding(s) ranked ({summary})")
    print(f"    -> {root / 'attack_vectors.txt'}")
    for f in findings[:5]:
        print(f"       [{f.severity.upper()}] {f.title} ({f.asset})")

    with progress.stage("Stage 11 — report generation"):
        report_path = render_report_v2(root, target, root / "report.html", vuln_scan=args.vuln_scan)

    print(f"\n[+] Stage 11 — Report written to {report_path}")
    if getattr(args, "verify", False):
        _run_verify_suite(target, root, args)
    print(f"[+] Pipeline complete: {progress.summary()}")


def _run_verify_suite(target: str, root: Path, args) -> None:
    """--verify: run every verify/ class against the engagement folder (active
    testing, opt-in only), then re-render the report so the Active
    Verification tab shows the results."""
    from modules import verification
    print("\n[*] Verification suite (--verify) — active testing: payloads at in-scope hosts")
    results = verification.run_verify_suite(
        root,
        cookie=args.verify_cookie,
        headers=args.verify_header or [],
        slow=args.verify_slow,
    )
    completed = [r for r in results if r.get("returncode") == 0]
    failed = [r["class"] for r in results if r.get("returncode") != 0]
    print(f"\n[*] Verification suite: {len(completed)}/{len(results)} class(es) completed "
          f"cleanly" + (f" (issues: {', '.join(failed)})" if failed else ""))
    report_path = render_report_v2(root, target, root / "report.html", vuln_scan=args.vuln_scan)
    print(f"[+] Report refreshed with verification results: {report_path}")


# Everything Stage 9 writes. Moved aside before --scan so an earlier result is
# never graded as if this run produced it.
STAGE9_OUTPUTS = (
    "wpscan/*.txt", "MISC/sslscan.txt", "MISC/testssl.txt", "MISC/ssh-audit.txt",
    "MISC/ike-scan.txt", "MISC/subzy.txt", "MISC/socialhunter.txt", "MISC/git_exposure.txt",
    "MISC/deser_cookies.txt", "MISC/clickjack_poc.html", "MISC/nuclei.txt", "MISC/nikto_*.txt",
)


def _find_engagement(args) -> Path | None:
    """The folder a previous full run created: the newest
    {client_name}_{YYYYMMDD} with -C, otherwise the bare target. New runs
    live under the dedicated engagements root (config.engagements_dir());
    folders created before that root existed live directly in the repo root
    and are still found (legacy)."""
    bases = [config.engagements_dir(), config.REPO_ROOT]
    if not args.client_name:
        for base in bases:
            root = base / args.target
            if root.is_dir():
                return root
        return None
    dated = re.compile(re.escape(args.client_name) + r"_\d{8}")
    matches: dict[str, Path] = {}
    for base in bases:
        if not base.is_dir():
            continue
        for p in base.iterdir():
            if p.is_dir() and dated.fullmatch(p.name):
                matches.setdefault(p.name, p)  # engagements root wins ties
    return matches[sorted(matches)[-1]] if matches else None


def _archive_stage9(root: Path) -> None:
    files = [f for pattern in STAGE9_OUTPUTS for f in root.glob(pattern)]
    if not files:
        return
    dest = root / "previous" / datetime.now().strftime("%Y%m%d_%H%M%S")
    for f in files:
        target = dest / f.relative_to(root)
        target.parent.mkdir(parents=True, exist_ok=True)
        f.replace(target)
    print(f"[*] Moved {len(files)} earlier Stage 9 result file(s) to {dest}")


def _archive_previous_run(root: Path) -> None:
    """A full run starts from empty result folders so nothing from an earlier
    run is graded again. Old results are moved, not deleted."""
    names = sorted({d.split("/", 1)[0] for d in setup.DIRS})
    items = [root / n for n in names if any(f.is_file() for f in (root / n).rglob("*"))]
    items += [root / n for n in ("attack_vectors.json", "attack_vectors.txt", "report.html", "run_status.json")
              if (root / n).is_file()]
    if not items:
        return
    dest = root / "previous" / datetime.now().strftime("%Y%m%d_%H%M%S")
    dest.mkdir(parents=True, exist_ok=True)
    for item in items:
        item.replace(dest / item.name)
    setup.create_engagement(str(root))
    print(f"[*] Moved the earlier run's results to {dest}")


def run_scan_only(args, parser) -> None:
    """--scan: rerun Stages 9-11 against the hosts an earlier run's scope gate
    already approved. Scope cannot be changed here."""
    if args.scope_file or args.web_scope_file or args.md_domain or args.out_of_scope_file:
        parser.error("--scan reuses the scope of the earlier run — drop -S/-WS/-MD/-OS, "
                     "or run the full pipeline to change scope")

    root = _find_engagement(args)
    inscope_domain = root / "subdomain" / "INSCOPE_domain.txt" if root else None
    if not root or not read_lines(inscope_domain):
        parser.error("--scan needs an earlier full run: no results folder with "
                     "subdomain/INSCOPE_domain.txt found here")
    inscope_ip = root / "subdomain" / "INSCOPE_subdomain_ip.txt"

    # An exclusion added since the scope gate ran must still win.
    rules = scope.Scope.from_engagement(root)
    excluded = {host for host, _ in rules.split_excluded(read_lines(inscope_domain))[1]}
    excluded |= {
        host for host, _, ip in (line.partition(" -> ") for line in read_lines(inscope_ip))
        if ip and rules.is_excluded(host, ip)
    }
    if excluded:
        parser.error("out-of-scope.txt now excludes host(s) the earlier run approved, nothing "
                     f"was scanned (run the full pipeline again): {', '.join(sorted(excluded))}")

    print(f"[+] Reusing {root.resolve()} (scope gate from the earlier run)")
    if not (root / "nmap" / ".nmap_raw.xml").exists():
        print("[!] No port scan results in this folder — the SSL/TLS and SSH checks will be skipped")
    print("[*] Stage 0: python checks")
    if not toolcheck.ensure_python_deps():
        print("[!] Fix the Python dependencies above and re-run — nothing was scanned.")
        return

    _archive_stage9(root)
    progress = PipelineProgress(total_stages=3)
    progress.instrument_subprocess()
    _run_checks_and_report(args.target, root, args, progress, inscope_domain, inscope_ip)


def main():
    print_banner()
    toolcheck.add_user_bin_dirs()

    parser = argparse.ArgumentParser(
        prog="undertow",
        description="Recon automation for authorized external pentest engagements. "
        "Orchestrates an 11-stage (plus 6b, parameters) pipeline (subdomain enum -> alive-host probe -> hard "
        "scope gate -> ports/web/JS/vuln checks -> grading -> graded HTML report).",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-v", "--version", action="version", version=f"undertow {VERSION}")
    parser.add_argument("target", nargs="?", help="primary target domain to enumerate, e.g. example.com")
    parser.add_argument(
        "-C", "--client-name", metavar="NAME",
        help="client/brand name. Drives the auto-created engagement folder name "
        "(\"{client_name}_{YYYYMMDD}\", e.g. Acme_Corp_20261001) and is the default "
        "for --cloud-keyword if that isn't given separately. "
        "Falls back to the target domain for folder naming if not given.",
    )

    scope_group = parser.add_argument_group("scope input", "at least one of -S / -WS / -MD is required")
    scope_group.add_argument("-S", "--scope-file", metavar="PATH", help="scope.txt (IP/CIDR)")
    scope_group.add_argument("-WS", "--web-scope-file", metavar="PATH", help="web_scope.txt (FQDN suffix)")
    scope_group.add_argument(
        "-MD", "--md-domain", metavar="DOMAIN",
        help="bare root domain, written into web_scope.txt directly (no-scope-file fallback)",
    )
    scope_group.add_argument("-OS", "--out-of-scope-file", metavar="PATH", help="out-of-scope.txt (optional, always wins)")

    stage1_group = parser.add_argument_group("stage 1 — subdomain enumeration")
    stage1_group.add_argument(
        "--github-token", metavar="TOKEN",
        help="GitHub token for the optional github-subdomains passive source. Prefer "
        "GITHUB_TOKEN in .undertow.config (see --config) over passing it here — a CLI "
        "flag is visible in shell history and `ps`",
    )
    stage1_group.add_argument("--wordlist", metavar="PATH", help="opt-in puredns+dnsgen permutation bruteforce with this wordlist")

    stage2_group = parser.add_argument_group("stage 2 — alive-host probe")
    stage2_group.add_argument(
        "--extra-ports", metavar="PORTS",
        help="comma-separated extra port(s) to add to Stage 2's httpx web-port list and Stage "
        "4's nmap -p list — e.g. a non-standard app port like a local test target on :40000 "
        "that isn't in EXPANDED_WEB_PORTS/DEFAULT_PORTS",
    )

    stage4_group = parser.add_argument_group("stage 4 — port scan")
    stage4_group.add_argument(
        "--shodan-use-cli", action="store_true",
        help="use the authenticated `shodan host` CLI (org + CVEs, costs 1 query credit/IP) "
        "instead of the free InternetDB endpoint",
    )

    stage5_group = parser.add_argument_group("stage 5 — web/URL discovery")
    stage5_group.add_argument(
        "--ffuf-wordlist", metavar="PATH",
        help="content-discovery wordlist (default: bundled wordlists/wordlist.txt, ~4900 entries)",
    )

    stage6_group = parser.add_argument_group("stage 6 — JS analysis")
    stage6_group.add_argument(
        "--js-semgrep", action="store_true",
        help="opt-in: run `semgrep scan --config auto --verbose` against downloaded live JS. "
        "Weak fit for minified black-box JS — additive, not a replacement for jsleak",
    )

    stage8_group = parser.add_argument_group("stage 8 — cloud assets")
    stage8_group.add_argument(
        "--cloud-keyword", metavar="KEYWORD",
        help="company/brand keyword for cloud_enum. Defaults to --client-name if not given "
        "separately; never guessed from the domain, skipped entirely if neither is given",
    )

    stage9_group = parser.add_argument_group("stage 9 — service / vulnerability checks")
    stage9_group.add_argument(
        "--vuln-scan", action="store_true",
        help="opt-in: run nuclei/nikto-class active vuln templates (also gates stage 6's "
        "nuclei credential-disclosure pass), never default",
    )
    stage9_group.add_argument(
        "--wpscan-api-token", metavar="TOKEN",
        help="WPScan vulnerability-DB API token (avoids rate-limiting on -e vp,u). Prefer "
        "WPSCAN_API_TOKEN in .undertow.config (see --config) over passing it here",
    )

    general_group = parser.add_argument_group("general")
    general_group.add_argument(
        "--recon-only", action="store_true",
        help="run only the recon stages 1-8 (no Stage 9 service checks), then grade "
        "and report what was found",
    )
    general_group.add_argument(
        "--scan", action="store_true",
        help="rerun only Stage 9 checks, grading and the report on an earlier run's results "
        "folder (same target or -C; no scope flags)",
    )
    general_group.add_argument(
        "--verify", action="store_true",
        help="opt-in ACTIVE testing: after the pipeline (or --recon-only / --scan), run "
             "every verify/ class against the engagement folder (live exploit payloads at "
             "in-scope hosts; the stored-XSS tier submits marker payloads to discovered "
             "POST forms) and re-render report.html with the Active Verification tab "
             "populated. Off by default -- a default run never fires exploit payloads",
    )
    general_group.add_argument(
        "--verify-cookie", metavar="COOKIE",
        help="with --verify: session Cookie header value for the authenticated verify tiers "
             "(xss stored pass, idor authenticated object swap, debug_logic, graphapi)",
    )
    general_group.add_argument(
        "--verify-header", action="append", metavar="NAME:VALUE",
        help="with --verify: extra request header for the authenticated verify tiers (repeatable)",
    )
    general_group.add_argument(
        "--verify-slow", action="store_true",
        help="with --verify: also run the slow time-based tiers (sqli/rce sleep probes); "
             "skipped by default",
    )
    general_group.add_argument("--timeout", type=int, default=180, metavar="SECONDS", help="per-tool timeout (default: 180)")
    general_group.add_argument(
        "--config", metavar="PATH",
        help="KEY=VALUE token config file (GITHUB_TOKEN, WPSCAN_API_TOKEN). Default: "
        ".undertow.config in the repo root. A matching --xxx-token flag always "
        "overrides the config file value",
    )

    tools_group = parser.add_argument_group("stage 0 — tool check")
    tools_group.add_argument(
        "--check-tools", action="store_true",
        help="check (and optionally install) required tools, then exit",
    )
    tools_group.add_argument("--install", action="store_true", help="with --check-tools, auto-install missing tools")

    args = parser.parse_args()

    cfg = config.load_config(Path(args.config) if args.config else None)
    if not args.github_token:
        args.github_token = cfg.get("GITHUB_TOKEN")
    if not args.wpscan_api_token:
        args.wpscan_api_token = cfg.get("WPSCAN_API_TOKEN")

    if args.check_tools:
        print("[*] Stage 0: checking required tools")
        status = toolcheck.check_tools(CHECKED_TOOLS, auto_install=args.install)
        toolcheck.print_status(status)
        print("[*] Stage 0: python checks")
        toolcheck.ensure_python_deps(check_only=not args.install)
        return

    if not args.target:
        parser.error("target is required unless using --check-tools")

    if args.scan and args.recon_only:
        parser.error("--scan and --recon-only are opposites, pick one")

    if not args.verify and (args.verify_cookie or args.verify_header or args.verify_slow):
        parser.error("--verify-cookie/--verify-header/--verify-slow require --verify")

    if args.scan:
        run_scan_only(args, parser)
        return

    if not (args.scope_file or args.web_scope_file or args.md_domain):
        parser.error("at least one of -S/-WS/-MD is required — there is no scope to gate on")

    scope_errors = _scope_input_errors(args)
    if scope_errors:
        parser.error("scope input problems, nothing was scanned:\n  " + "\n  ".join(scope_errors))

    if args.cloud_keyword is None:
        args.cloud_keyword = args.client_name

    folder_name = f"{args.client_name}_{datetime.now().strftime('%Y%m%d')}" if args.client_name else args.target
    root = setup.create_engagement(folder_name)
    print(f"[+] Engagement directory ready at {root.resolve()}")

    print("[*] Stage 0: python checks")
    if not toolcheck.ensure_python_deps():
        print("[!] Fix the Python dependencies above and re-run — nothing was scanned.")
        return

    _archive_previous_run(root)
    _apply_scope_inputs(root, args)

    run_pipeline(args.target, root, args)


if __name__ == "__main__":
    main()
