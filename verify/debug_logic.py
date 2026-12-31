#!/usr/bin/env python3
"""verify/debug_logic.py -- debug-surface / logic-flaw verification against an
UNDERTOW engagement's own recon output.

    python3 verify/debug_logic.py <engagement_folder> [--timeout 10]
                                  [--delay 0.2] [--cookie COOKIE]
                                  [--header 'Name: Value']

Same explicitly-invoked, scope-gated pattern as verify/xss.py, sqli.py,
lfi.py, ssrf.py, ssti.py, redirect.py, idor.py and rce.py. It sends live
requests at in-scope hosts -- confirm the engagement's authorization covers
active testing first.

Methodology:

  1. Debug-surface scan: every debug-style URL already in the recon URL pool
     (actuator / console / debug / pprof / server-status / metrics / health
     / phpinfo / profiler / ...) plus a small curated manifest of standard
     debug endpoints is fetched. A debug endpoint is CONFIRMED only when the
     response carries verifiably internal data -- never on a bare 200:
       - stack traces / heap dumps (Java HPROF, thread dumps)
       - environment variables / configuration secrets (KEY=VALUE dump or
         JSON env/config keys like DB_PASSWORD, AWS_SECRET_ACCESS_KEY)
       - internal class/handler names (Java package/class identifiers)
       - internal (RFC1918) addresses / configuration endpoints
       - Prometheus metrics, Apache server-status, Go pprof profiler data
       - request traces exposing headers (Authorization, Cookie)
     A reachable 200 without such data is recorded as
     `reachable_no_internal_data` (classify, do not exploit); 401/403 is
     recorded as restricted.

  2. Logic-flaw / console-command candidates: candidates whose parameter name
     is debug-ish (cmd/command/action/query/trace/...) are probed with a
     small benign value ladder (env/info/status/version/help/debug/config/
     list) -- e.g. a diagnostics console's `cmd=env` dumping the environment
     is confirmed on the same internal-data signature (never on a bare 200).
     App-specific logic flaws that need judgement are left unconfirmed.

Output: Loot/verification/debug_logic/debug_logic_verification.txt + .json +
an overview all_findings.html plus one poc.html folder per confirmed finding.
"""
from __future__ import annotations

import argparse
import base64
import html
import json
import re
import shlex
import sys
import time
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


DEBUG_PATH_RE = re.compile(
    r"^/(?:actuator(?:/|$)|console(?:/|$)|debug(?:/|$)|pprof(?:/|$)|"
    r"server-status/?$|server-info|metrics$|healthz?$|readyz|livez|status$|info$|"
    r"phpinfos?(?:\.php)?$|php_info|_profiler|__debug__|telescope|horizon|"
    r"debugbar|_ignition|_wdt|jolokia|h2-console|trace$|heapdump$|env$)",
    re.IGNORECASE)
DEBUG_PARAM_RE = re.compile(
    r"^(?:cmd|command|exec|shell|action|query|debug|diag|run|op|probe|trace|"
    r"test|check|status|info)$", re.IGNORECASE)
COMMAND_VALUES = ("env", "info", "status", "version", "help", "debug", "config", "list")

# Standard debug endpoints probed even if the recon crawl missed them.
DEBUG_MANIFEST = (
    "/actuator/env", "/actuator/heapdump", "/actuator/mappings",
    "/actuator/configprops", "/actuator/beans", "/actuator/threaddump",
    "/actuator/httptrace", "/debug/pprof/", "/debug/pprof/cmdline",
    "/debug/pprof/goroutine?debug=1", "/debug/pprof/heap",
    "/server-status", "/server-info", "/metrics", "/console", "/phpinfo.php",
)

_ENV_LINE_RE = re.compile(r"(?m)^([A-Z][A-Z0-9_]{2,40})=(.+)$")
_ENV_SENSITIVE_RE = re.compile(
    r"(?i)(?:^|[_\W])(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|ACCESS_KEY|"
    r"PRIVATE_KEY|DSN|JWT|CREDENTIAL)(?:$|[_\W])")
_PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
_JAVA_CLASS_RE = re.compile(r"\b(?:[a-z][a-z0-9_]*\.){2,}[A-Z][A-Za-z0-9_]*\b")
_TRACEBACK_RE = re.compile(
    r"traceback \(most recent call last\)|fatal error:.*on line \d+|"
    r"\bpanic: |\bat [\w.$]+\([\w.]+\.java:\d+\)", re.IGNORECASE)


def _snippet(text: str, needle: str, width: int = 90) -> str:
    i = text.lower().find(needle.lower())
    if i == -1:
        return needle
    return text[max(0, i - 20): i + width].replace("\n", " ").strip()[:140]


def _walk_json_env(node, found: set[str]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            kl = str(k)
            if _ENV_SENSITIVE_RE.search(kl):
                if isinstance(v, str) and v.strip():
                    found.add(kl)
                elif isinstance(v, dict) and str(v.get("value", "")).strip():
                    found.add(kl)
            _walk_json_env(v, found)
    elif isinstance(node, list):
        for x in node:
            _walk_json_env(x, found)


def _json_trace_headers(node) -> str | None:
    if isinstance(node, dict):
        for k, v in node.items():
            if str(k).lower() == "headers" and isinstance(v, dict):
                for hk, hv in v.items():
                    if str(hk).lower() in ("authorization", "cookie", "x-api-key") \
                            and str(hv).strip():
                        return f"{hk}: {str(hv)[:60]}"
            hit = _json_trace_headers(v)
            if hit:
                return hit
    elif isinstance(node, list):
        for x in node:
            hit = _json_trace_headers(x)
            if hit:
                return hit
    return None


def detect_internal_data(text: str, raw: bytes, path: str) -> dict | None:
    """Verifiably-internal-data signature in a debug-surface response, or
    None. Never triggered by a bare 200 / generic page."""
    body = text or ""
    low = body.lower()
    if raw[:16].startswith(b"JAVA PROFILE"):
        return {"kind": "Java heap dump (HPROF)", "match": "JAVA PROFILE header"}
    m = _TRACEBACK_RE.search(body)
    if m:
        return {"kind": "stack trace", "match": _snippet(body, m.group(0)[:30])}
    if "apache server status" in low:
        return {"kind": "Apache server-status", "match": _snippet(body, "Apache Server Status")}
    if re.search(r"(?m)^# HELP \S+", body) and re.search(r"(?m)^# TYPE \S+", body):
        return {"kind": "Prometheus metrics", "match": _snippet(body, "# HELP")}

    # environment variables / configuration secrets
    env_lines = _ENV_LINE_RE.findall(body)
    sensitive = sorted({k for k, v in env_lines if _ENV_SENSITIVE_RE.search(k) and v.strip()})
    if sensitive:
        return {"kind": "environment variables / secrets dump",
                "match": "sensitive env keys: " + ", ".join(sensitive[:6])}
    if len({k for k, _ in env_lines}) >= 4:
        return {"kind": "environment variables dump",
                "match": "env keys: " + ", ".join(sorted({k for k, _ in env_lines})[:6])}
    json_ok = False
    data = None
    if body.strip().startswith(("{", "[")):
        try:
            data = json.loads(body)
            json_ok = True
        except ValueError:
            json_ok = False
    if json_ok:
        found_env: set[str] = set()
        _walk_json_env(data, found_env)
        if found_env:
            return {"kind": "configuration / environment secrets (JSON)",
                    "match": "sensitive config keys: " + ", ".join(sorted(found_env)[:6])}
        hit = _json_trace_headers(data)
        if hit:
            return {"kind": "request trace exposing headers", "match": hit}

    # Go pprof profiler surface
    lp = (path or "").lower()
    if "pprof" in lp:
        if re.search(r"<title>\s*/debug/pprof", body, re.IGNORECASE) \
                or "types of profiles available" in low:
            return {"kind": "Go pprof profiler", "match": "pprof profile index"}
        if lp.rstrip("/").endswith("/debug/pprof/cmdline") and len(raw) > 5:
            return {"kind": "Go pprof process cmdline", "match": body.strip()[:120]}
        if len(raw) > 50:
            return {"kind": "Go pprof profile data",
                    "match": f"{len(raw)} bytes of profiler output"}

    # internal addresses / internal configuration endpoints
    ip = _PRIVATE_IP_RE.search(body)
    if ip:
        return {"kind": "internal address / configuration disclosure",
                "match": _snippet(body, ip.group(0))}
    # internal Java class / handler names
    cls = _JAVA_CLASS_RE.search(body)
    if cls:
        return {"kind": "internal class / handler mapping", "match": cls.group(0)}
    return None


def probe_url(cand: "common.Candidate", value: str) -> str:
    parts = urlsplit(cand.url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    rendered: list[str] = []
    replaced = False
    for k, v in pairs:
        if k == cand.param and not replaced:
            rendered.append(f"{quote(k)}={quote(value, safe='')}")
            replaced = True
        elif k == cand.param:
            continue
        elif v == "FUZZ":
            continue
        else:
            rendered.append(f"{quote(k)}={quote(v, safe='')}")
    if not replaced:
        rendered.append(f"{quote(cand.param)}={quote(value, safe='')}")
    return urlunsplit(parts._replace(query="&".join(rendered)))


def build_poc_curl(probe: str) -> str:
    return f"curl -sk {shlex.quote(probe)}"


def build_poc_html(url: str, row: dict, poc_url: str) -> str:
    host = urlsplit(url).hostname or url
    esc_url = html.escape(url)
    esc_curl = html.escape(row["poc_curl"])
    esc_sig = html.escape(str(row.get("evidence_signature") or ""))
    esc_kind = html.escape(str(row.get("evidence_name") or "internal data"))
    description = (
        f"The debug surface at {esc_url} is reachable and returns verifiably internal "
        f"application data ({esc_kind}): {esc_sig}."
    )
    impact = (
        "Exposed debug/console/operations endpoints leak environment variables, credentials, "
        "internal hostnames/addresses, stack traces or configuration -- giving an attacker "
        "direct material for further compromise (credential reuse, internal pivoting, or "
        "debug-console exploitation)."
    )
    steps = [
        "Run the PoC command above from a terminal with network access to the target "
        "(reproduces the confirming request standalone).",
        "Observe the internal data signature in the response body.",
    ]
    environment = [
        "curl (or any HTTP client)",
        f"Target: {html.escape(host)}",
        f"Evidence: {esc_sig}",
    ]
    return common.render_poc_html(
        title=f"Debug Surface PoC - {host}",
        vuln_type="Debug Surface / Information Disclosure",
        target=host, source=row.get("source", ""), method="GET",
        param=row.get("param", "(endpoint)"),
        severity="High", description=description, impact=impact,
        poc_block=f"<pre><code>{esc_curl}</code></pre><p>{esc_sig}</p>",
        steps=steps, environment=environment,
    )


ALL_FINDINGS_CSS = """
:root{color-scheme:light;--bg:#f9f9f7;--surface:#fcfcfb;--text:#0b0b0b;
  --muted:#898781;--border:rgba(11,11,11,.1);--accent:#2a78d6;
  --crit:#d03b3b;--warn:#fab219;--good:#0ca30c}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0d0d0d;
  --surface:#1a1a19;--text:#fff;--muted:#898781;--border:rgba(255,255,255,.1)}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
  font-family:system-ui,-apple-system,"Segoe UI",sans-serif;font-size:14px;line-height:1.5}
header{background:var(--surface);border-bottom:1px solid var(--border);
  padding:18px 28px}h1{margin:0;font-size:18px;letter-spacing:.04em}
header .sub{color:var(--muted);font-size:12px;margin-top:2px}
main{max-width:1000px;margin:0 auto;padding:20px 24px 60px}
.stats{color:var(--muted);font-size:12px;margin-bottom:14px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;
  padding:16px 18px;margin-bottom:14px}
.head{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px}
.title{font-weight:650;font-size:14px;word-break:break-all;margin:4px 0 2px}
.meta{color:var(--muted);font-size:12px;margin-bottom:6px}
code{background:var(--bg);padding:1px 6px;border-radius:4px;font-size:12px}
.badge{display:inline-flex;padding:2px 8px;border-radius:4px;font-size:10.5px;
  font-weight:700;text-transform:uppercase;background:rgba(12,163,12,.14);color:var(--good)}
.badge.ev{background:rgba(42,120,214,.14);color:var(--accent)}
.payload{background:var(--bg);border:1px solid var(--border);border-radius:6px;
  padding:8px 10px;font-size:12px;overflow-x:auto;white-space:pre-wrap;
  word-break:break-all;margin:6px 0}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}
.btn{display:inline-block;padding:6px 12px;border-radius:6px;border:1px solid var(--border);
  text-decoration:none;color:var(--text);font-size:12.5px}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
.empty{color:var(--muted);font-style:italic}
"""


def build_all_findings_html(root: Path, rows: list[dict]) -> str:
    confirmed = [r for r in rows if r.get("confirmed")]
    cards: list[str] = []
    for r in confirmed:
        actions = []
        if r.get("poc_url"):
            actions.append(
                f'<a class="btn primary" href="{html.escape(r["poc_url"], quote=True)}" '
                f'target="_blank" rel="noopener">Open PoC URL &rarr;</a>')
        if r.get("poc_html"):
            parts = str(r["poc_html"]).replace("\\", "/").split("/")
            rel = "/".join(parts[-2:]) if len(parts) >= 2 else parts[-1]
            actions.append(f'<a class="btn" href="{html.escape(rel, quote=True)}">PoC page</a>')
        cards.append(f"""
  <div class="card">
    <div class="head">
      <span class="badge">confirmed</span>
      <span class="badge ev">{html.escape(str(r.get('evidence_name') or ''))}</span>
    </div>
    <div class="title">GET {html.escape(r.get("url", ""))}</div>
    <div class="meta">param <code>{html.escape(str(r.get("param", "")))}</code>
      &middot; source {html.escape(str(r.get("source", "")))}</div>
    <div class="payload"><code>{html.escape(str(r.get("evidence_payload") or ""))}</code></div>
    <div class="payload"><code>{html.escape(str(r.get("evidence_signature") or ""))}</code></div>
    <div class="payload"><code>{html.escape(str(r.get("poc_curl") or ""))}</code></div>
    <div class="actions">{"".join(actions)}</div>
  </div>""")
    body = "".join(cards) if cards else '<div class="empty">no confirmed debug-surface findings</div>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UNDERTOW — confirmed debug-surface findings</title>
<style>{ALL_FINDINGS_CSS}</style></head>
<body>
<header><h1>UNDERTOW — confirmed debug-surface / information-disclosure findings</h1>
<div class="sub">{html.escape(str(root))}</div></header>
<main>
<div class="stats">{len(confirmed)} confirmed finding(s) of {len(rows)} candidate(s) tested</div>
{body}
</main></body></html>
"""


def _safe_text(s: str) -> str:
    return "".join(c if c in ("\n", "\t") or ord(c) >= 32 else f"\\x{ord(c):02x}" for c in s)


def _debug_surface_urls(root: Path, hosts: set[str]) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()
    origins: list[str] = []

    def add(url: str) -> None:
        if url in seen:
            return
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return
        if not common.is_inscope_url(url, hosts):
            return
        if DEBUG_PATH_RE.search(parts.path or "/"):
            seen.add(url)
            urls.append(url)
        origin = f"{parts.scheme}://{parts.netloc}"
        if origin not in origins:
            origins.append(origin)

    urls_file = root / "Loot" / "urls.txt"
    if urls_file.is_file():
        for line in urls_file.read_text(errors="replace").splitlines():
            line = line.strip()
            if line:
                add(line)
    for origin in origins[:4]:
        for path in DEBUG_MANIFEST:
            add(origin + path)
    return urls


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/debug_logic.py", description=__doc__.splitlines()[0])
    ap.add_argument("engagement_folder")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--delay", type=float, default=0.2)
    ap.add_argument("--cookie", metavar="COOKIE",
                    help="session Cookie header value for authenticated surfaces")
    ap.add_argument("--header", action="append", metavar="NAME:VALUE",
                    help="extra request header (repeatable)")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/debug_logic.py sends live requests at in-scope hosts.")
    print("[!] Confirm this engagement's authorization covers active testing")
    print("[!] before continuing.\n")

    hosts = common.inscope_hosts(root)
    session = common.build_session(args.cookie, args.header)
    report_rows: list[dict] = []
    finding_index = 0

    def add_confirmed(url: str, param: str, source: str, technique: str,
                      evidence_payload: str, sig: dict, poc_url: str,
                      attempts: list[dict] | None = None) -> dict:
        nonlocal finding_index
        finding_index += 1
        host = urlsplit(url).hostname or url
        finding_dir = common.finding_folder(root, "debug_logic", finding_index,
                                            host, param or "endpoint")
        row = {
            "url": url, "param": param, "method": "GET", "source": source,
            "confirmed": True, "verdict": "confirmed_debug_surface",
            "technique": technique, "evidence_name": sig["kind"],
            "evidence_payload": evidence_payload,
            "evidence_signature": sig["match"],
            "poc_curl": build_poc_curl(poc_url), "poc_url": poc_url,
            "screenshot": None, "poc_html": None,
            "attempts": attempts or [],
        }
        poc_path = finding_dir / "poc.html"
        poc_path.write_text(build_poc_html(url, row, poc_url), encoding="utf-8")
        row["poc_html"] = str(poc_path.relative_to(root)).replace("\\", "/")
        return row

    # ---- debug-surface scan
    surfaces = _debug_surface_urls(root, hosts)
    print(f"[*] debug-surface scan: {len(surfaces)} URL(s)")
    for url in surfaces:
        time.sleep(args.delay)
        try:
            resp = session.get(url, timeout=args.timeout, allow_redirects=False)
        except (requests.exceptions.RequestException, ValueError) as exc:
            report_rows.append({"url": url, "param": "(endpoint)", "method": "GET",
                                "source": "url-pool", "confirmed": False,
                                "verdict": "request_error", "error": str(exc)})
            continue
        path = urlsplit(url).path or "/"
        if resp.status_code == 200:
            sig = detect_internal_data(resp.text, resp.content, path)
            if sig:
                row = add_confirmed(url, "(endpoint)", "url-pool", "debug_surface",
                                    "GET " + url, sig, url)
                report_rows.append(row)
                print(f"    [surface] CONFIRMED {url} -> {sig['kind']} ({sig['match'][:70]})")
                print(f"       PoC page: {row['poc_html']}")
                continue
            report_rows.append({"url": url, "param": "(endpoint)", "method": "GET",
                                "source": "url-pool", "confirmed": False,
                                "verdict": "reachable_no_internal_data",
                                "status": resp.status_code})
        elif resp.status_code in (401, 403):
            report_rows.append({"url": url, "param": "(endpoint)", "method": "GET",
                                "source": "url-pool", "confirmed": False,
                                "verdict": "restricted", "status": resp.status_code})
        else:
            report_rows.append({"url": url, "param": "(endpoint)", "method": "GET",
                                "source": "url-pool", "confirmed": False,
                                "verdict": "no_signal", "status": resp.status_code})

    # ---- debug-ish parameter candidates (console commands etc.)
    candidates = [c for c in common.load_candidates(root, "debug_logic", hosts)
                  if c.method == "GET" and DEBUG_PARAM_RE.match(c.param)]
    print(f"[*] debug-parameter candidates: {len(candidates)}")
    for cand in candidates:
        attempts: list[dict] = []
        confirmed_row = None
        for value in COMMAND_VALUES:
            url = probe_url(cand, value)
            if not common.is_inscope_url(url, hosts):
                continue
            time.sleep(args.delay)
            try:
                resp = session.get(url, timeout=args.timeout, allow_redirects=False)
            except (requests.exceptions.RequestException, ValueError) as exc:
                attempts.append({"value": value, "error": str(exc)})
                continue
            rec = {"value": value, "status": resp.status_code, "length": len(resp.content)}
            attempts.append(rec)
            if resp.status_code != 200:
                continue
            sig = detect_internal_data(resp.text, resp.content, urlsplit(url).path or "/")
            if sig:
                rec["signature"] = sig["kind"]
                confirmed_row = add_confirmed(
                    cand.url, cand.param, cand.source, "debug_console_command",
                    f"{cand.param}={value}", sig, url, attempts)
                break
        print(f"[param] {cand.url[:100]} param={cand.param} (source: {cand.source})")
        if confirmed_row:
            report_rows.append(confirmed_row)
            print(f"    -> CONFIRMED ({confirmed_row['evidence_name']}) via "
                  f"{confirmed_row['evidence_payload']}: "
                  f"{confirmed_row['evidence_signature'][:80]}")
            print(f"       PoC: {confirmed_row['poc_curl']}")
            print(f"       PoC page: {confirmed_row['poc_html']}")
        else:
            report_rows.append({
                "url": cand.url, "param": cand.param, "method": cand.method,
                "source": cand.source, "confirmed": False, "verdict": "no_signal",
                "technique": "debug_console_command", "attempts": attempts,
            })
            print("    -> no_signal")

    out_dir = root / "Loot" / "verification" / "debug_logic"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "debug_logic_verification.json"
    out_txt = out_dir / "debug_logic_verification.txt"
    all_html = out_dir / "all_findings.html"
    out_json.write_text(json.dumps(report_rows, indent=2), encoding="utf-8")
    all_html.write_text(build_all_findings_html(root, report_rows), encoding="utf-8")

    lines = [
        "UNDERTOW verify/debug_logic.py -- debug-surface verification",
        f"engagement: {root}",
        f"rows: {len(report_rows)} | confirmed: "
        f"{sum(1 for r in report_rows if r.get('confirmed'))}",
        "",
        "Verdicts: confirmed_debug_surface (verifiably internal data -- env secrets, stack "
        "traces, heap dump, pprof/status/metrics, internal class names or addresses, trace "
        "headers) | reachable_no_internal_data | restricted | no_signal | request_error.",
        "=" * 70,
        "",
    ]
    for row in report_rows:
        lines.append(f"URL: {row['url']}")
        lines.append(f"  param={row['param']} method={row.get('method')} source={row['source']}")
        if row.get("error"):
            lines.append(f"  ERROR: {_safe_text(row['error'])}")
            lines.append("")
            continue
        lines.append(f"  verdict: {row['verdict']}")
        if row.get("confirmed"):
            lines.append(f"  CONFIRMED ({row['evidence_name']}): "
                         f"{_safe_text(str(row.get('evidence_payload')))}")
            lines.append(f"  evidence: {_safe_text(str(row.get('evidence_signature')))}")
            lines.append(f"  PoC: {row['poc_curl']}")
            lines.append(f"  one-click PoC URL: {row['poc_url']}")
            if row.get("poc_html"):
                lines.append(f"  standalone PoC page: {row['poc_html']}")
        lines.append("")

    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nwrote {out_txt}")
    print(f"wrote {out_json}")
    print(f"wrote {all_html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
