"""Stage 9 — Service / Vulnerability Checks for UNDERTOW.

Moved to end, in-scope only (absolute rule 6) — everything here is
intrusive/active, the same caution tier as the credential-spray stage that
was removed entirely. nuclei/nikto specifically are opt-in behind
`--vuln-scan`, never default.

  wpscan (only if WordPress actually detected)       -> wpscan/<host>.txt
  sslscan (hosts with 443/8443 open, from Stage 4's
  cached nmap XML)                                    -> MISC/sslscan.txt
  testssl.sh (same host set)                          -> MISC/testssl.txt
  ssh-audit (hosts with 22 open, from Stage 4)        -> MISC/ssh-audit.txt
  ike-scan (every in-scope IP — Stage 4 never scans
  UDP/500, so this is its own active probe, not
  gated by a prior "port open" signal)                -> MISC/ike-scan.txt
  subzy (subdomain takeover, every in-scope host)     -> MISC/subzy.txt
  socialhunter (broken social links)                  -> MISC/socialhunter.txt
  git exposure check (/.git/HEAD)                     -> MISC/git_exposure.txt
  deser/JWT cookie fingerprint (untrusted-            -> MISC/deser_cookies.txt
  deser / signed-object magic markers, passive GET per host)
  clickjack PoC generation (X-Frame-Options/CSP)      -> MISC/clickjack_poc.html
  nuclei (opt-in --vuln-scan)                         -> MISC/nuclei.txt
  nikto (opt-in --vuln-scan)                          -> MISC/nikto_<host>.txt

Dropped: nmap ssl-enum-ciphers — redundant with sslscan+testssl.sh (same
redundant-tool-cut pattern used throughout this pipeline); it's also not a
separately named file in output/example_engagement's mock layout.

Table shapes below match CLAUDE.md's Stage 9 column-shape mandate exactly:
WPScan (Plugin/Theme, Version, Vulnerable-to), SSL/TLS (IP/FQDN, TLS1.0,
TLS1.1), IKE (Asset, Hash found?), Subzy (Subdomain, Likelihood %), SocialHunter
(Asset, Broken link), Clickjack (Asset, Vulnerable Yes/No).
"""
from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import requests

from . import knowledge, runner
from .runner import StageResult, ToolResult
from .scope import get_in_scope

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


# ------------------------------------------------------------------ shared

def _resolve_base_url(host: str, timeout: int) -> str | None:
    """Scheme resolution for checks that need a real URL, not just a
    hostname — alive_domain.txt (Stage 2) doesn't retain which scheme/port
    actually responded, so this re-probes https then http, same convention
    EyeWitness's --prepend-https effectively does for Stage 7.
    """
    for scheme in ("https", "http"):
        try:
            resp = requests.head(f"{scheme}://{host}/", timeout=min(timeout, 10), allow_redirects=False)
            if resp.status_code < 500:
                return f"{scheme}://{host}"
        except requests.RequestException:
            continue
    return None


def _hosts_with_port(nmap_xml_path: Path, ports: set[str]) -> list[str]:
    """IPs from Stage 4's cached nmap XML with any of the given ports open."""
    if not nmap_xml_path.exists():
        return []
    try:
        root = ET.fromstring(nmap_xml_path.read_text())
    except ET.ParseError:
        return []
    hosts = []
    for host_el in root.findall("host"):
        addr_el = host_el.find("address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        for port_el in host_el.findall(".//port"):
            if port_el.get("portid") not in ports:
                continue
            state_el = port_el.find("state")
            if state_el is not None and state_el.get("state") == "open":
                hosts.append(ip)
                break
    return sorted(set(hosts))


# ------------------------------------------------------------------- wpscan

def _run_wpscan(hosts: list[str], outdir: Path, timeout: int, engagement_root: Path, wpscan_api_token: str | None = None) -> list[ToolResult]:
    if not runner.have("wpscan"):
        return [ToolResult(tool="wpscan", ran=False, error="not installed")]

    results = []
    any_run = False
    for host in hosts:
        url = _resolve_base_url(host, timeout)
        if not url:
            continue
        any_run = True
        argv = ["wpscan", "--url", url, "--random-user-agent", "--disable-tls-checks",
                "--no-update", "-e", "vp,u", "--format", "cli-no-color"]
        if wpscan_api_token:
            argv += ["--api-token", wpscan_api_token]
        try:
            proc = subprocess.run(
                argv,
                capture_output=True, text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, f"{host}.txt", exc.stdout or "", exc.stderr or "")
            results.append(ToolResult(tool="wpscan", ran=True, error=f"{host}: timeout after {timeout}s"))
            continue

        runner.save_raw(engagement_root, f"{host}.txt", proc.stdout, proc.stderr)
        output = ANSI_RE.sub("", proc.stdout)
        if "WordPress version" not in output:
            if "does not seem to be running WordPress" in output:
                continue  # not a WordPress site — no file, per the spec's "(if WordPress detected)"
            # Anything else is an aborted scan (missing database, block,
            # redirect, bad option) and must not read as clean.
            tail = [ln.strip() for ln in (output + "\n" + ANSI_RE.sub("", proc.stderr)).splitlines() if ln.strip()]
            reason = next((ln for ln in tail if "Scan Aborted" in ln), tail[-1] if tail else "no output")
            results.append(ToolResult(tool="wpscan", ran=True, returncode=proc.returncode,
                                      error=f"{host}: scan did not complete — {reason[:160]} (see RAW/raw_{host}.txt)"))
            continue

        # Keep the whole report: vulnerabilities sit on "| [!] Title:" lines
        # under each item, and section headers on "[i]" lines.
        findings = [ln.rstrip() for ln in output.splitlines() if ln.strip()]
        outfile = outdir / f"{host}.txt"
        runner.write_lines(outfile, findings)
        results.append(ToolResult(tool="wpscan", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(findings), detail=host))

    if not any_run:
        return [ToolResult(tool="wpscan", ran=False, error="no in-scope host resolved over http(s)")]
    return results or [ToolResult(tool="wpscan", ran=True, lines=0, detail="no WordPress sites detected")]


# ------------------------------------------------------------------ SSL/TLS

def _run_sslscan(ip: str, timeout: int, engagement_root: Path) -> tuple[str, str]:
    """Returns (tls1.0 Yes/No, tls1.1 Yes/No) for one host, 'n/a' on failure."""
    try:
        proc = subprocess.run(
            ["sslscan", "--no-colour", ip], capture_output=True, text=True, timeout=min(timeout, 60),
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, f"sslscan_{ip}.txt", exc.stdout or "", exc.stderr or "")
        return "n/a", "n/a"
    runner.save_raw(engagement_root, f"sslscan_{ip}.txt", proc.stdout, proc.stderr)
    out = proc.stdout
    tls10 = "Yes" if re.search(r"^TLSv1\.0\s+enabled", out, re.MULTILINE) else "No"
    tls11 = "Yes" if re.search(r"^TLSv1\.1\s+enabled", out, re.MULTILINE) else "No"
    return tls10, tls11


def _tls_targets(tls_ips: list[str], inscope_ip_file: Path) -> list[str]:
    """In-scope names on each TLS address, so SNI reaches the right site; the
    bare address when no name points at it."""
    names: dict[str, list[str]] = {}
    for line in runner.read_lines(inscope_ip_file):
        host, sep, ip = line.partition(" -> ")
        if sep and host != ip:
            names.setdefault(ip, []).append(host)
    return sorted({t for ip in tls_ips for t in names.get(ip, [ip])})


def _ssl_result(tool: str, outfile: Path, total: int, incomplete: list[str]) -> ToolResult:
    if not incomplete:
        return ToolResult(tool=tool, ran=True, returncode=0, outfile=outfile, lines=total)
    reason = f"{len(incomplete)} of {total} target(s) not completed: {', '.join(incomplete[:5])}"
    # no outfile when nothing completed -> [FAIL] rather than [PARTIAL]
    return ToolResult(tool=tool, ran=True, outfile=outfile if len(incomplete) < total else None,
                      lines=total - len(incomplete), error=reason)


def _run_ssl_checks(targets: list[str], outdir: Path, timeout: int, engagement_root: Path) -> list[ToolResult]:
    results = []

    if not targets:
        return [ToolResult(tool="sslscan", ran=False, error="no in-scope hosts with 443/8443 open")]

    if runner.have("sslscan"):
        rows = ["# IP/FQDN                          TLS1.0   TLS1.1"]
        incomplete = []
        for target in targets:
            tls10, tls11 = _run_sslscan(target, timeout, engagement_root)
            if tls10 == "n/a":
                incomplete.append(f"{target} (timeout)")
            rows.append(f"{target:<35}{tls10:<9}{tls11}")
        outfile = outdir / "sslscan.txt"
        runner.write_lines(outfile, rows)
        results.append(_ssl_result("sslscan", outfile, len(targets), incomplete))
    else:
        results.append(ToolResult(tool="sslscan", ran=False, error="not installed"))

    if runner.have("testssl.sh"):
        limit = runner.effective_timeout("testssl.sh", timeout)
        lines, incomplete = [], []
        for target in targets:
            try:
                # protocols, certificate, known vulnerabilities; batch = never prompt
                proc = subprocess.run(
                    [runner.testssl_bin(), "--quiet", "--color", "0", "--warnings", "batch",
                     "-p", "-S", "-U", target],
                    capture_output=True, text=True, errors="replace", timeout=limit,
                )
            except subprocess.TimeoutExpired as exc:
                runner.save_raw(engagement_root, f"testssl_{target}.txt", exc.stdout or "", exc.stderr or "")
                lines.append(f"{target} -> timeout after {limit}s")
                incomplete.append(f"{target} (timeout after {limit}s)")
                continue
            runner.save_raw(engagement_root, f"testssl_{target}.txt", proc.stdout, proc.stderr)
            if "Testing protocols" not in proc.stdout:
                lines.append(f"{target} -> not completed")
                incomplete.append(f"{target} (no results, see RAW)")
                continue
            # case-sensitive: testssl prints "not vulnerable (OK)" for passes
            issues = [
                " ".join(ANSI_RE.sub("", ln).split())
                for ln in proc.stdout.splitlines()
                if re.search(r"VULNERABLE|NOT ok|\bexpired\b", ln)
            ]
            issues = list(dict.fromkeys(issues))  # testssl lists some issues once per cipher group checked
            summary = ", ".join(issues[:8]) if issues else "no notable issues flagged"
            lines.append(f"{target} -> {summary}")
        outfile = outdir / "testssl.txt"
        runner.write_lines(outfile, lines)
        results.append(_ssl_result("testssl.sh", outfile, len(targets), incomplete))
    else:
        results.append(ToolResult(tool="testssl.sh", ran=False, error="not installed"))

    return results


# ----------------------------------------------------------------- ssh-audit

def _run_ssh_audit(ssh_hosts: list[str], outdir: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not ssh_hosts:
        return ToolResult(tool="ssh-audit", ran=False, error="no in-scope hosts with 22 open")
    if not runner.have("ssh-audit"):
        return ToolResult(tool="ssh-audit", ran=False, error="not installed")

    lines = []
    for ip in ssh_hosts:
        try:
            proc = subprocess.run(
                ["ssh-audit", ip], capture_output=True, text=True, timeout=min(timeout, 30),
            )
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, f"ssh-audit_{ip}.txt", exc.stdout or "", exc.stderr or "")
            lines.append(f"{ip}:22 -> timeout after {min(timeout, 30)}s")
            continue
        runner.save_raw(engagement_root, f"ssh-audit_{ip}.txt", proc.stdout, proc.stderr)
        out = ANSI_RE.sub("", proc.stdout)
        banner_m = re.search(r"banner:\s*(.+)", out)
        banner = banner_m.group(1).strip() if banner_m else "unknown banner"
        warn_count = len(re.findall(r"\(warn\)|\(fail\)", out))
        summary = "no weak algorithms detected" if warn_count == 0 else f"{warn_count} weak algorithm(s) flagged"
        lines.append(f"{ip}:22 -> {banner}, {summary}")

    outfile = outdir / "ssh-audit.txt"
    runner.write_lines(outfile, lines)
    return ToolResult(tool="ssh-audit", ran=True, returncode=0, outfile=outfile, lines=len(lines))


# ------------------------------------------------------------------ ike-scan

def _run_ike_scan(ips: list[str], outdir: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not ips:
        return ToolResult(tool="ike-scan", ran=False, error="no in-scope IPs")
    if not runner.have("ike-scan"):
        return ToolResult(tool="ike-scan", ran=False, error="not installed")

    rows = ["# Asset                    Hash found?   Detail"]
    found_any = False
    for ip in ips:
        try:
            proc = subprocess.run(
                ["ike-scan", "--aggressive", "--id=test", ip],
                capture_output=True, text=True, timeout=min(timeout, 30),
            )
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, f"ike-scan_{ip}.txt", exc.stdout or "", exc.stderr or "")
            continue
        runner.save_raw(engagement_root, f"ike-scan_{ip}.txt", proc.stdout, proc.stderr)
        out = proc.stdout
        # ike-scan never prints a literal "no response" per host — a silent
        # target just gets no result line at all, and the real signal is the
        # run's summary ("N returned handshake; M returned notify"). Checking
        # for non-empty stdout alone is wrong: the start/end banner lines are
        # always present even with zero responses (confirmed live).
        summary_m = re.search(r"(\d+) returned handshake; (\d+) returned notify", out)
        if not summary_m or (int(summary_m.group(1)) == 0 and int(summary_m.group(2)) == 0):
            continue  # no IKE service here — don't pad the report with negatives
        hash_found = "Yes" if re.search(r"HASH|SA=", out) else "No"
        detail = "Aggressive mode enabled - PSK hash retrievable" if hash_found == "Yes" else "responded, no PSK hash extracted"
        rows.append(f"{ip}:500/udp{'':<15}{hash_found:<13} {detail}")
        found_any = True

    if not found_any:
        return ToolResult(tool="ike-scan", ran=True, returncode=0, lines=0, detail="no IKE/VPN gateways responded")

    outfile = outdir / "ike-scan.txt"
    runner.write_lines(outfile, rows)
    return ToolResult(tool="ike-scan", ran=True, returncode=0, outfile=outfile, lines=len(rows) - 1)


# --------------------------------------------------------------------- subzy

def _run_subzy(inscope_domain_file: Path, outdir: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("subzy"):
        return ToolResult(tool="subzy", ran=False, error="not installed")
    hosts = runner.read_lines(inscope_domain_file)
    if not hosts:
        return ToolResult(tool="subzy", ran=False, error="INSCOPE_domain.txt is empty")

    def _one_pass(extra_args: list[str], pass_name: str) -> dict[str, str]:
        """Returns {subdomain: VERDICT}."""
        try:
            proc = subprocess.run(
                ["subzy", "run", "--targets", str(inscope_domain_file), "--concurrency", "20",
                 "--timeout", str(min(timeout, 20)), *extra_args],
                capture_output=True, text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, f"subzy_{pass_name}.txt", exc.stdout or "", exc.stderr or "")
            return {}
        runner.save_raw(engagement_root, f"subzy_{pass_name}.txt", proc.stdout, proc.stderr)
        verdicts = {}
        for line in proc.stdout.splitlines():
            line = ANSI_RE.sub("", line)
            m = re.match(r"^\[\s*(.+?)\s*\]\s*-\s*(\S.+)$", line.strip())
            if m:
                verdicts[m.group(2).strip()] = m.group(1).strip().upper()
        return verdicts

    # subzy's --https is a single on/off switch, not "try both": a plain run
    # defaults to http and reports HTTP ERROR for any https-only host (real
    # bug hit on real data — confirmed every VPN/Citrix-style host in this
    # engagement failed this way without it). Running both passes and
    # preferring whichever actually got a real verdict covers both cases
    # without assuming every future engagement is https-only too.
    http_verdicts = _one_pass([], "http")
    https_verdicts = _one_pass(["--https"], "https")
    if not http_verdicts and not https_verdicts:
        return ToolResult(tool="subzy", ran=True, error="no output from either http or https pass")

    rows = ["# Subdomain                                    Likelihood   Detail"]
    for subdomain in sorted(set(http_verdicts) | set(https_verdicts)):
        verdict = http_verdicts.get(subdomain, "HTTP ERROR")
        if verdict == "HTTP ERROR":
            verdict = https_verdicts.get(subdomain, verdict)
        if verdict == "VULNERABLE":
            likelihood, detail = "100%", "fingerprint match — possible unclaimed resource, verify manually"
        elif verdict == "NOT VULNERABLE":
            likelihood, detail = "0%", "no fingerprint match"
        else:
            likelihood, detail = "n/a", verdict.lower()
        rows.append(f"{subdomain:<45} {likelihood:<12} {detail}")

    outfile = outdir / "subzy.txt"
    runner.write_lines(outfile, rows)
    return ToolResult(tool="subzy", ran=True, returncode=0, outfile=outfile, lines=len(rows) - 1)


# --------------------------------------------------------------- socialhunter

def _run_socialhunter(urls: list[str], outdir: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not urls:
        return ToolResult(tool="socialhunter", ran=False, error="no resolvable in-scope URLs")
    if not runner.have("socialhunter"):
        return ToolResult(tool="socialhunter", ran=False, error="not installed")

    url_file = outdir / ".socialhunter_urls.txt"
    runner.write_lines(url_file, urls)
    try:
        proc = subprocess.run(
            ["socialhunter", "-f", str(url_file)], capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, "socialhunter.txt", exc.stdout or "", exc.stderr or "")
        url_file.unlink(missing_ok=True)
        return ToolResult(tool="socialhunter", ran=True, error=f"timeout after {timeout}s")
    runner.save_raw(engagement_root, "socialhunter.txt", proc.stdout, proc.stderr)
    url_file.unlink(missing_ok=True)

    rows = ["# Asset               Broken link                          Detail"]
    for line in proc.stdout.splitlines():
        line = ANSI_RE.sub("", line).strip()
        if not line or "broken" not in line.lower():
            continue
        rows.append(line)

    if len(rows) == 1:
        return ToolResult(tool="socialhunter", ran=True, returncode=proc.returncode, lines=0, detail="no broken social links found")

    outfile = outdir / "socialhunter.txt"
    runner.write_lines(outfile, rows)
    return ToolResult(tool="socialhunter", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(rows) - 1)


# ------------------------------------------------------------------ git exposure

def _run_git_exposure(hosts: list[str], outdir: Path, timeout: int) -> ToolResult:
    if not hosts:
        return ToolResult(tool="git-exposure", ran=False, error="no in-scope hosts")

    lines = []
    for host in hosts:
        url = _resolve_base_url(host, timeout)
        if not url:
            continue
        try:
            resp = get_in_scope(requests.get, f"{url}/.git/HEAD", hosts, timeout=min(timeout, 10))
        except requests.RequestException:
            continue
        # A real git HEAD file is tiny and matches one rigid format exactly:
        # "ref: refs/heads/<branch>\n" or a bare 40-char SHA1. A loose
        # substring check for "HEAD"/"ref:" false-positives constantly on
        # soft-404 apps that return 200 + their normal HTML for any path
        # (confirmed live: a 25KB HTML page containing "<head>" was wrongly
        # flagged as exposed git ref data).
        body = resp.text.strip()
        is_real_git_head = resp.status_code == 200 and len(body) < 200 and (
            re.match(r"^ref:\s*refs/", body) or re.fullmatch(r"[0-9a-f]{40}", body)
        )
        if is_real_git_head:
            lines.append(f"{host}/.git/ -> 200 (EXPOSED — ref data readable)")
        else:
            lines.append(f"{host}/.git/ -> {resp.status_code} (not exposed)")

    if not lines:
        return ToolResult(tool="git-exposure", ran=True, lines=0, detail="no hosts reachable for check")

    outfile = outdir / "git_exposure.txt"
    runner.write_lines(outfile, lines)
    return ToolResult(tool="git-exposure", ran=True, returncode=0, outfile=outfile, lines=len(lines))


# -------------------------------------------------------------------- clickjack

def _run_clickjack(hosts: list[str], outdir: Path, timeout: int) -> ToolResult:
    if not hosts:
        return ToolResult(tool="clickjack", ran=False, error="no in-scope hosts")

    verdicts: list[tuple[str, bool, str]] = []
    for host in hosts:
        url = _resolve_base_url(host, timeout)
        if not url:
            continue
        try:
            resp = get_in_scope(requests.get, url, hosts, timeout=min(timeout, 10))
        except requests.RequestException:
            continue
        if 300 <= resp.status_code < 400:
            continue  # redirects out of scope: these aren't the page's headers
        xfo = resp.headers.get("X-Frame-Options", "")
        csp = resp.headers.get("Content-Security-Policy", "")
        protected = bool(xfo) or "frame-ancestors" in csp.lower()
        reason = f"X-Frame-Options: {xfo}" if xfo else (
            "frame-ancestors CSP present" if protected else "no X-Frame-Options/CSP frame-ancestors"
        )
        verdicts.append((host, not protected, reason))

    if not verdicts:
        return ToolResult(tool="clickjack", ran=True, lines=0, detail="no hosts reachable for check")

    vulnerable = [host for host, is_vuln, _ in verdicts if is_vuln]
    iframes = "\n".join(f'<iframe src="{_resolve_base_url(h, 1) or h}"></iframe>' for h in vulnerable[:5])
    comments = "\n".join(
        f'<!-- {host}: Vulnerable={"Yes" if is_vuln else "No"} ({reason}) -->' for host, is_vuln, reason in verdicts
    )
    html = f"<!doctype html><html><body>\n{iframes}\n</body></html>\n{comments}\n"

    outfile = outdir / "clickjack_poc.html"
    outfile.write_text(html)
    return ToolResult(tool="clickjack", ran=True, returncode=0, outfile=outfile, lines=len(verdicts))


# ------------------------------------------------- deser/JWT cookie fingerprints

# Wire-format fingerprints for untrusted-deserialization surfaces (Java/.NET/
# Python/PHP/Node magic markers) plus JWT `alg:none` cross-checking. Passive:
# cookies are read off a
# single GET per host — same non-intrusive tier as the git-exposure clickjack
# checks. Cookie values are URL-decoded and Base64-decoded before matching so
# the magic markers are caught however they travel.
DESER_COOKIE_FORMATS = knowledge.DESER_COOKIE_FORMATS


def _jwt_cookie_alg(value: str) -> str | None:
    """Return the JWT 'alg' claim when the value carries a JWT, else None.

    The value may be raw (eyJ...) or URL-encoded; the header is the first
    Base64url segment, possibly unpadded.
    """
    import base64
    import binascii
    import json
    from urllib.parse import unquote

    for candidate in (value, unquote(value)):
        seg = candidate.split(".")[0].replace("+", "-").replace("/", "_")
        if not seg.lower().startswith("eyj"):
            continue
        try:
            seg += "=" * (-len(seg) % 4)
            header = json.loads(base64.urlsafe_b64decode(seg))
        except (binascii.Error, ValueError):
            continue
        alg = header.get("alg") if isinstance(header, dict) else None
        if isinstance(alg, str):
            return alg
    return None


def _run_deser_probe(hosts: list[str], outdir: Path, timeout: int) -> ToolResult:
    if not hosts:
        return ToolResult(tool="deser-cookie-check", ran=False, error="no in-scope hosts")

    hits = []
    for host in hosts:
        url = _resolve_base_url(host, timeout)
        if not url:
            continue
        try:
            resp = get_in_scope(requests.get, url, hosts, timeout=min(timeout, 10))
        except requests.RequestException:
            continue
        # requests collapses multiple Set-Cookie headers into one comma-joined
        # value in .headers; resp.raw exposes them individually.
        try:
            raw_headers = resp.raw.headers.getlist("Set-Cookie")
        except AttributeError:
            raw_headers = [resp.headers["Set-Cookie"]] if "Set-Cookie" in resp.headers else []
        for raw in raw_headers:
            name, _, value = raw.partition("=")
            name = name.split(";")[0].strip()
            value = value.split(";")[0].strip()  # signature/flags stripped
            if not value:
                continue
            matched = next(
                ((label, detail) for label, marker, detail in DESER_COOKIE_FORMATS
                 if re.search(marker, value)),
                None,
            )
            if matched:
                label, detail = matched
                hits.append(f"{host} -> {name} : {label} — {detail}")
                continue
            # JWT context: alg:none is a real forgery vector; any other JWT is
            # recorded as ungraded context for the tester's manual work.
            alg = _jwt_cookie_alg(value)
            if alg is None:
                continue
            if alg.lower() == "none":
                hits.append(f"{host} -> {name} : JWT alg:none — token carries no signature verification, forgeable")
            else:
                hits.append(f"{host} -> {name} : JWT (alg={alg}) — info only, monitor for RS256→HS256/kid-injection surface")

    if not hits:
        return ToolResult(tool="deser-cookie-check", ran=True, lines=0, detail="no serialization/JWT cookie patterns found")

    rows = ["# Host               Cookie : Format / Detail"] + hits
    outfile = outdir / "deser_cookies.txt"
    runner.write_lines(outfile, rows)
    return ToolResult(tool="deser-cookie-check", ran=True, returncode=0, outfile=outfile, lines=len(hits))


# --------------------------------------------------------- nuclei/nikto (opt-in)

def _run_nuclei(inscope_domain_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("nuclei"):
        return ToolResult(tool="nuclei", ran=False, error="not installed")
    hosts = runner.read_lines(inscope_domain_file)
    if not hosts:
        return ToolResult(tool="nuclei", ran=False, error="INSCOPE_domain.txt is empty")
    timeout = runner.effective_timeout("nuclei", timeout)
    try:
        proc = subprocess.run(
            ["nuclei", "-l", str(inscope_domain_file), "-t", "http/cves/", "-t", "dns/", "-silent"],
            capture_output=True, text=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool="nuclei", ran=True, error=f"timeout after {timeout}s")
    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    lines = [ln.rstrip() for ln in proc.stdout.splitlines() if ln.strip()]
    runner.write_lines(outfile, lines)
    return ToolResult(tool="nuclei", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


def _run_nikto(hosts: list[str], outdir: Path, timeout: int, engagement_root: Path) -> list[ToolResult]:
    if not runner.have("nikto"):
        return [ToolResult(tool="nikto", ran=False, error="not installed")]
    timeout = runner.effective_timeout("nikto", timeout)
    results = []
    for host in hosts:
        url = _resolve_base_url(host, timeout)
        if not url:
            continue
        outfile = outdir / f"nikto_{host}.txt"
        try:
            proc = subprocess.run(
                ["nikto", "-host", url, "-output", str(outfile), "-Format", "txt"],
                capture_output=True, text=True, timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
            results.append(ToolResult(tool="nikto", ran=True, error=f"{host}: timeout after {timeout}s"))
            continue
        runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
        lines = runner.count_lines(outfile)
        results.append(ToolResult(tool="nikto", ran=True, returncode=proc.returncode, outfile=outfile, lines=lines, detail=host))
    return results or [ToolResult(tool="nikto", ran=False, error="no in-scope host resolved over http(s)")]


# --------------------------------------------------------------- orchestrate

def run_stage9(
    inscope_domain_file: Path,
    inscope_ip_file: Path,
    engagement_root: Path,
    *,
    timeout: int = 180,
    vuln_scan: bool = False,
    wpscan_api_token: str | None = None,
) -> StageResult:
    stage = StageResult(stage="Stage 9 — Service / Vulnerability Checks")

    hosts = runner.read_lines(inscope_domain_file)
    ips = sorted({line.split(" -> ", 1)[1] for line in runner.read_lines(inscope_ip_file) if " -> " in line})
    if not hosts and not ips:
        stage.add(ToolResult(tool="service_checks", ran=False, error="no in-scope hosts/IPs"))
        return stage

    misc_dir = engagement_root / "MISC"
    misc_dir.mkdir(parents=True, exist_ok=True)
    wpscan_dir = engagement_root / "wpscan"
    wpscan_dir.mkdir(parents=True, exist_ok=True)
    nmap_xml = engagement_root / "nmap" / ".nmap_raw.xml"

    for r in _run_wpscan(hosts, wpscan_dir, timeout, engagement_root, wpscan_api_token=wpscan_api_token):
        stage.add(r)

    tls_hosts = _hosts_with_port(nmap_xml, {"443", "8443"})
    for r in _run_ssl_checks(_tls_targets(tls_hosts, inscope_ip_file), misc_dir, timeout, engagement_root):
        stage.add(r)

    ssh_hosts = _hosts_with_port(nmap_xml, {"22"})
    stage.add(_run_ssh_audit(ssh_hosts, misc_dir, timeout, engagement_root))

    stage.add(_run_ike_scan(ips, misc_dir, timeout, engagement_root))
    stage.add(_run_subzy(inscope_domain_file, misc_dir, timeout, engagement_root))

    resolved_urls = [u for h in hosts if (u := _resolve_base_url(h, timeout))]
    stage.add(_run_socialhunter(resolved_urls, misc_dir, timeout, engagement_root))

    stage.add(_run_git_exposure(hosts, misc_dir, timeout))
    stage.add(_run_deser_probe(hosts, misc_dir, timeout))
    stage.add(_run_clickjack(hosts, misc_dir, timeout))

    if vuln_scan:
        stage.add(_run_nuclei(inscope_domain_file, misc_dir / "nuclei.txt", timeout, engagement_root))
        for r in _run_nikto(hosts, misc_dir, timeout, engagement_root):
            stage.add(r)

    return stage
