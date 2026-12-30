"""Stage 2 — Alive Host + IP Discovery for UNDERTOW.

  httpx -l all_domain.txt -p <expanded port list> -title -sc -ip -tech-detect
      -> subdomain/alive_domain.txt   ("host [status] [title] [ip]")
  grep -i "login|admin" on titles
      -> subdomain/login_endpoints.txt  (metadata only, not its own stage)
  whatweb -a 1 (passive) over the same alive URLs
      -> subdomain/whatweb_frameworks.txt ("host -> Plugin, Plugin")
  tech-detect + whatweb plugins + knowledge.py passive-signature profiles
      -> subdomain/framework_map.txt   ("host -> tech1, tech2 | server: X",
        the framework fingerprint Stage 10 grades against and that
        knowledge.FRAMEWORK_PROFILES drives the per-stack test plan from)

httpx's own stdout write is not used directly: we run it with -json so every
field can be parsed and re-emitted in the exact "host [status] [title] [ip]"
line format the rest of the pipeline (and the report) expects.
"""
from __future__ import annotations

import json
import subprocess
import urllib.parse
from pathlib import Path

from . import knowledge, runner
from .runner import StageResult, ToolResult
from .scope import Scope, get_in_scope

# Expanded web port list: standard 80/443 plus the common alt-http(s)/admin
# ports actually seen fronting client web apps.
EXPANDED_WEB_PORTS = "80,81,443,591,2082,2087,2095,3000,8000,8008,8080,8081,8088,8443,8834,8888,9000,9090,9443,10000"

LOGIN_TITLE_KEYWORDS = ("login", "admin")

# WhatWeb plugin names that are pure noise for framework fingerprinting (they
# describe every response) — dropped from the display list. Their matched
# strings still feed the passive-signature evidence check, which is where
# cookie names and body markers get recognized.
WHATWEB_NOISE = {
    "country", "ip", "title", "httpserver", "email", "md5", "cookies",
    "redirectlocation", "meta-refresh", "open-graph", "meta-author",
    "content-type", "x-ua-compatible", "framebreak", "html-object",
    "x-frame-options", "strict-transport-security", "favicon-caching",
    "paginationnumbers", "junk", "html-frames", "httponly", "json",
}


def _whatweb_evidence(entry: dict) -> str:
    """Lowercase evidence haystack for one whatweb target: plugin names plus
    every matched string value the JSON log carries."""
    parts = [str(entry.get("target", ""))]
    for name, data in (entry.get("plugins") or {}).items():
        parts.append(name.lower())
        if isinstance(data, dict):
            for v in data.values():
                if isinstance(v, list):
                    parts.extend(str(x).lower() for x in v)
                elif v is not None:
                    parts.append(str(v).lower())
    return " ".join(parts)


def _format_alive_line(host: str, status: str, title: str, ip: str) -> str:
    return f"{host} [{status}] [{' '.join(str(title).split())}] [{ip}]"


def _cookie_flags(resp) -> list[dict]:
    """Secure/HttpOnly/SameSite flags per Set-Cookie, plus a crude JWT-shape
    check (three dot-separated base64url segments) -- the Attack Surface
    Map's 'session management: cookie/JWT' row. requests' cookiejar drops
    the raw flags, so this re-walks the raw Set-Cookie header values."""
    import re as _re
    rows = []
    for raw in resp.raw.headers.get_all("Set-Cookie", []) if hasattr(resp.raw.headers, "get_all") else []:
        parts = raw.split(";")
        name_val = parts[0]
        name, _, value = name_val.partition("=")
        name = name.strip()
        if not name:
            continue
        # Attribute tokens only (parts[1:]), never the whole raw line -- a
        # cookie literally NAMED "insecure_cookie" would otherwise false-
        # positive the Secure flag via a plain substring search on parts[0].
        attrs = [p.strip().lower() for p in parts[1:]]
        jwt_like = bool(_re.match(r"^[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}$", value.strip()))
        rows.append({
            "name": name,
            "secure": any(a == "secure" for a in attrs),
            "httponly": any(a == "httponly" for a in attrs),
            "samesite": next((p.split("=", 1)[1].strip() for p in parts[1:]
                              if p.strip().lower().startswith("samesite=")), None),
            "jwt_like": jwt_like,
        })
    return rows


def _native_profile_pass(host_url: dict[str, str], stage: StageResult) -> tuple[dict[str, list[str]], dict[str, dict]]:
    """Passive signature pass over profile cookie/header/body markers — the
    complement to whatweb: whatweb's JSON log only exposes its plugin hits,
    while `FRAMEWORK_PROFILES` markers (laravel_session, authenticity_token,
    __NEXT_DATA__, whitelabel error pages...) are checked here directly from
    one GET per alive host (same harmless tier, plain HTML fetch). Fails
    soft per host; returns ({host: [profile labels]}, {host: auth_surface}).

    auth_surface piggybacks on this exact same GET (no extra request) to
    also capture the Attack Surface Map's Authentication-section raw
    material: CSP presence/policy, cookie Secure/HttpOnly/SameSite/JWT-shape
    flags, and which OAuth/SSO provider(s) the homepage federates to
    (knowledge.OAUTH_SIGNATURES over the same headers+body already in hand).
    """
    out: dict[str, list[str]] = {}
    auth: dict[str, dict] = {}
    session = runner.http_session()
    for host, url in host_url.items():
        try:
            resp = get_in_scope(session.get, url, list(host_url), timeout=8)
        except Exception:
            continue
        evidence_parts = [url]
        evidence_parts.extend(f"{k}: {v}" for k, v in resp.headers.items())
        evidence_parts.extend(resp.cookies.keys())
        body_lower = ""
        try:
            body_lower = resp.text[:30000].lower()
            evidence_parts.append(body_lower)
        except Exception:
            pass
        matched = knowledge.match_profiles(" ".join(evidence_parts))
        if matched:
            out[host] = [f"{p.label}" for p in matched]

        csp = resp.headers.get("Content-Security-Policy") or resp.headers.get("Content-Security-Policy-Report-Only")
        haystack = f"{url} {body_lower} " + " ".join(f"{k}:{v}" for k, v in resp.headers.items())
        oauth = sorted({name for name, rx in knowledge.OAUTH_SIGNATURES if rx.search(haystack)})
        auth[host] = {
            "csp_present": bool(csp), "csp_policy": csp or "", "cookies": _cookie_flags(resp),
            "oauth_providers": oauth,
        }
    return out, auth


def _run_whatweb(host_urls: dict[str, str], outdir: Path, timeout: int, engagement_root: Path, stage: StageResult) -> dict[str, list[str]]:
    """Passive whatweb pass over the alive URLs. Returns {host: [plugin names]}
    (display-grade, noise-dropped) or {} — never raises.

    Runs after httpx; one URL scheme per host as seen alive by httpx. -a 1 is
    the passive profile: no active probing, just header/cookie/body matching
    against whatweb's plugin database. Complements httpx -tech-detect (which
    is Wappalyzer-style and misses Laravel/Symfony/CF-class depth).
    """
    out: dict[str, list[str]] = {}
    if not runner.have("whatweb") or not host_urls:
        return out

    targets_file = outdir / ".whatweb_targets.txt"
    json_tmp = outdir / ".whatweb_native.json"
    targets_file.write_text("\n".join(host_urls.values()) + "\n", encoding="utf-8")
    try:
        proc = subprocess.run(
            ["whatweb", "-a", "1", "-q", "--no-errors", "--follow-redirect=never",
             "--log-json", str(json_tmp), "-i", str(targets_file)],
            capture_output=True,
            text=True,
            timeout=runner.effective_timeout("whatweb", timeout),
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, "whatweb.txt", exc.stdout or "", exc.stderr or "")
        stage.add(ToolResult(tool="whatweb", ran=True, error=f"timeout after {timeout}s"))
        return out

    runner.save_raw(engagement_root, "whatweb.txt", proc.stdout, proc.stderr)
    entries: list[dict] = []
    raw_log = json_tmp.read_text() if json_tmp.exists() else ""
    try:
        parsed = json.loads(raw_log or "[]")
        entries = parsed if isinstance(parsed, list) else [parsed]
    except ValueError:
        # whatweb emits one JSON doc per target line for some versions /
        # multi-target runs — parse line-wise and keep everything that parses.
        for ln in raw_log.splitlines():
            if not ln.strip():
                continue
            try:
                parsed = json.loads(ln)
                entries.extend(parsed if isinstance(parsed, list) else [parsed])
            except ValueError:
                continue
    if not entries:
        stage.add(ToolResult(tool="whatweb", ran=True, returncode=proc.returncode, error="no JSON output parsed"))
        return out

    display_lines: list[str] = []
    for entry in entries if isinstance(entries, list) else [entries]:
        target = str(entry.get("target", ""))
        # Key in httpx's key-space (bare host, no port) so stage-2 rows
        # about the same origin merge instead of drifting apart.
        host = ((urllib.parse.urlparse(target).hostname or "") or "").lower()
        if not host:
            continue
        plugins = entry.get("plugins") or {}
        display = sorted(
            name for name in plugins
            if name.lower() not in WHATWEB_NOISE and not name.lower().startswith("header")
        )
        out[host] = display

        evidence = _whatweb_evidence(entry)
        # Native passive-signature check over whatweb's own evidence: cookie
        # names / header / body markers that whatweb has matched but has no
        # dedicated stack plugin for spin up profile labels here.
        profile_matched = [p.label for p in knowledge.match_profiles(evidence)]
        merged_display = _merge_framework_parts(display, profile_matched)
        out[host] = merged_display
        display_lines.append(f"{host} -> {', '.join(merged_display)}" if merged_display else f"{host} -> (no interesting plugins)")

    outfile = outdir / "whatweb_frameworks.txt"
    runner.write_lines(outfile, sorted(set(display_lines)))
    stage.add(ToolResult(tool="whatweb", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(display_lines)))
    return out


def _merge_framework_parts(parts: list[str], additions: list[str]) -> list[str]:
    """Case-insensitive union, two-way containment: whatweb's 'Laravel' and a
    profile label 'Laravel (PHP)' collapse into whichever appears first."""
    merged = list(parts)
    for add in additions:
        if any(add.lower() == p.lower() or add.lower() in p.lower() or p.lower() in add.lower() for p in merged):
            continue
        merged.append(add)
    return merged


def run_stage2(all_domain_file: Path, engagement_root: Path, *, timeout: int = 300,
               extra_ports: str = "") -> StageResult:
    """Probe every host in all_domain.txt and write alive_domain.txt + login_endpoints.txt."""
    outdir = engagement_root / "subdomain"
    outdir.mkdir(parents=True, exist_ok=True)
    alive_file = outdir / "alive_domain.txt"
    login_file = outdir / "login_endpoints.txt"
    framework_file = outdir / "framework_map.txt"

    stage = StageResult(stage="Stage 2 — Alive Host + IP Discovery")
    hosts = runner.read_lines(all_domain_file)

    if not hosts:
        # scope.txt may hold only IPs with no names; Stage 3 still needs to run
        runner.write_lines(alive_file, [])
        stage.outputs["alive_domain"] = alive_file
        stage.add(ToolResult(tool="httpx", ran=False, error="all_domain.txt is empty, nothing to probe"))
        return stage

    if not runner.have("httpx"):
        stage.add(ToolResult(tool="httpx", ran=False, error="not installed"))
        return stage

    # Explicit exclusions are applied before any traffic is sent. Stage 3 adds
    # these to the OUT_OF_SCOPE audit file.
    hosts, excluded = Scope.from_engagement(engagement_root).split_excluded(hosts)
    excluded_file = outdir / "excluded_pre_probe.txt"
    runner.write_lines(excluded_file, [f"{h} -> {ip}  (matched out-of-scope.txt exclusion)" for h, ip in excluded])
    stage.add(ToolResult(tool="scope-exclusions", ran=True, outfile=excluded_file, lines=len(excluded)))
    if not hosts:
        stage.add(ToolResult(tool="httpx", ran=False, error="every host matched out-of-scope.txt"))
        return stage

    web_ports = EXPANDED_WEB_PORTS + ("," + extra_ports if extra_ports else "")
    try:
        proc = subprocess.run(
            [
                runner.httpx_bin(), "-p", web_ports, "-title", "-sc", "-ip",
                "-tech-detect", "-web-server", "-json", "-silent",
                "-timeout", "5", "-retries", "0", "-threads", "100",
            ],
            input="\n".join(hosts),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, alive_file.name, exc.stdout or "", exc.stderr or "")
        stage.add(ToolResult(tool="httpx", ran=True, error=f"timeout after {timeout}s"))
        return stage

    runner.save_raw(engagement_root, alive_file.name, proc.stdout, proc.stderr)
    alive_lines = []
    login_lines = []
    host_techs: dict[str, list[str]] = {}
    host_webserver: dict[str, str] = {}
    host_url: dict[str, str] = {}
    for line in proc.stdout.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        host = data.get("host", data.get("input", "")).strip()
        status = str(data.get("status_code", ""))
        title = data.get("title", "")
        ip = data.get("host_ip") or data.get("ip", "") or ""
        if not host:
            continue
        alive_lines.append(_format_alive_line(host, status, title, ip))
        if any(kw in title.lower() for kw in LOGIN_TITLE_KEYWORDS):
            login_lines.append(_format_alive_line(host, status, title, ip))

        # Fingerprint raw material: httpx's Wappalyzer-style tech list plus
        # the raw Server header. Merged with whatweb's passive findings below.
        techs = [t.strip() for t in data.get("tech") or [] if t and t.strip()]
        webserver = str(data.get("webserver") or "").strip()
        if techs:
            host_techs.setdefault(host.lower(), []).extend(techs)
        if webserver and webserver.lower() != "no":
            host_webserver.setdefault(host.lower(), webserver)
        if data.get("url"):
            host_url[host.lower()] = str(data["url"])

    # Passive whatweb fingerprinting (default-on; skipped cleanly if not
    # installed or it times out) merged into the same framework map ...
    ww_techs = _run_whatweb(host_url, outdir, timeout, engagement_root, stage)
    # ... plus the native passive-signature pass over profile cookie/header/
    # body markers, which works from one GET per host with zero extra deps.
    # The same GET also fills in auth_surface (CSP/cookie/OAuth) below.
    native_labels, auth_surface = _native_profile_pass(host_url, stage)

    framework_lines = []
    for host in sorted(set(host_techs) | set(host_webserver) | set(ww_techs) | set(native_labels)):
        parts = []
        merged_techs = _merge_framework_parts(
            host_techs.get(host, []),
            (ww_techs.get(host) or []) + (native_labels.get(host) or []),
        )
        if merged_techs:
            parts.append(", ".join(sorted(set(merged_techs))))
        webserver = host_webserver.get(host, "")
        if webserver:
            parts.append(f"server: {webserver}")
        if parts:
            framework_lines.append(f"{host} -> {' | '.join(parts)}")

    runner.write_lines(alive_file, sorted(alive_lines))
    result = ToolResult(
        tool="httpx",
        ran=True,
        returncode=proc.returncode,
        outfile=alive_file,
        lines=len(alive_lines),
    )
    stage.add(result)
    stage.outputs["alive_domain"] = alive_file

    if framework_lines:
        runner.write_lines(framework_file, sorted(framework_lines))
        stage.outputs["framework_map"] = framework_file

    if login_lines:
        runner.write_lines(login_file, sorted(login_lines))
        stage.outputs["login_endpoints"] = login_file

    if auth_surface:
        security_headers_file = outdir / "security_headers.json"
        security_headers_file.write_text(json.dumps(auth_surface, indent=2), encoding="utf-8")
        stage.add(ToolResult(tool="security-headers", ran=True, outfile=security_headers_file, lines=len(auth_surface)))
        stage.outputs["security_headers"] = security_headers_file

    return stage


# --------------------------------------------------------------------------
# Legacy quick-pipeline helper. Kept only for undertow.py's old generic `run()`
# path until that pipeline is replaced by run_stage2() end to end. Do not
# extend this — build onto run_stage2() instead.

def probe_hosts(hosts: list, timeout: int = 120) -> list:
    results = _run_httpx_legacy(hosts, timeout)
    if results:
        return results
    return _fallback_probe(hosts, timeout=5)


def _run_httpx_legacy(hosts: list, timeout: int) -> list:
    if not runner.have("httpx") or not hosts:
        return []
    try:
        proc = subprocess.run(
            ["httpx", "-silent", "-json", "-title", "-status-code", "-tech-detect", "-web-server", "-follow-redirects"],
            input="\n".join(hosts),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return []

    results = []
    for line in proc.stdout.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        results.append(
            {
                "url": data.get("url", ""),
                "host": data.get("host", ""),
                "status_code": data.get("status_code", ""),
                "title": data.get("title", ""),
                "webserver": data.get("webserver", ""),
                "tech": data.get("tech", []),
            }
        )
    return results


def _fallback_probe(hosts: list, timeout: int) -> list:
    import requests

    results = []
    for host in hosts:
        for scheme in ("https", "http"):
            url = f"{scheme}://{host}"
            try:
                resp = requests.get(url, timeout=timeout, allow_redirects=True)
                results.append(
                    {
                        "url": resp.url,
                        "host": host,
                        "status_code": resp.status_code,
                        "title": "",
                        "webserver": resp.headers.get("Server", ""),
                        "tech": [],
                    }
                )
                break
            except requests.RequestException:
                continue
    return results
