"""Stage 6c — Attack Surface Mapping for UNDERTOW.

Reads Stage 6b's own output (Loot/arjun.txt, Loot/params.txt) to build an API
endpoint inventory, then runs one lightweight, read-only, anonymous (no
cookies) GET per GET-method endpoint to learn whether it visibly requires
auth. This is new active traffic (opt-in via nothing extra — it's always
run, same tier as Stage 2/4/5's own default-on active probing), but strictly
read-only: POST endpoints are never probed here (arjun only confirms a
*parameter name* exists for them, not a safe request body to send, and some
POST actions are not idempotent — see RISKY_PATH_RE below for the same
non-idempotent-path denylist Stage 6b already uses for arjun itself).

Not a vuln-grading stage — this characterizes the surface for the report's
new "Attack Surface Map" tab; modules/grading.py stays the one place that
assigns severity (it does read this stage's api_endpoints.json for one
specific escalation: a sensitive-looking path that came back wide open with
zero auth signal — see grading._grade_attack_surface()).

  API endpoint inventory (Loot/arjun.txt + Loot/params.txt, deduped by
  path+method) + anonymous-access GET probe                -> Loot/api_endpoints.json
                                                             + Loot/api_endpoints.txt
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from . import runner
from .parameters import RISKY_PATH_RE
from .runner import StageResult, ToolResult
from .scope import filter_inscope_urls

MAX_ENDPOINTS = 75

_PARAMS_LINE = re.compile(r"^(\S+)\s+\[(\w+)\]\s+(\S.*)$")

# A response is only called "no auth required" when it looks like it
# actually carries data, not an error/placeholder page that happens to
# 200 — conservative on purpose, since this feeds a report claim.
LOGIN_REDIRECT_RE = re.compile(r"(?:login|signin|sign-in|sso|auth)", re.I)


def _load_endpoints(loot_dir: Path, hosts: list[str]) -> list[dict]:
    """Every (path, method) endpoint pair from arjun.txt + params.txt, deduped
    -- the same two files and line formats Stage 6b writes and verify/common.py
    independently parses (kept here as its own small copy rather than a cross
    -import: modules/ and verify/ are deliberately standalone, see CLAUDE.md)."""
    seen: set[tuple[str, str]] = set()
    out: list[dict] = []

    def add(url: str, method: str, param: str, source: str) -> None:
        if not filter_inscope_urls([url], hosts):
            return
        key = (url.split("?", 1)[0].rstrip("/"), method)
        if key in seen:
            out_row = next((o for o in out if (o["url"].split("?", 1)[0].rstrip("/"), o["method"]) == key), None)
            if out_row and param not in out_row["params"]:
                out_row["params"].append(param)
            return
        seen.add(key)
        out.append({"url": url, "method": method, "params": [param], "source": source})

    for brute_name in ("x8.txt", "arjun.txt"):
        brute_file = loot_dir / brute_name
        for line in runner.read_lines(brute_file):
            url_part, sep, rest = line.partition(" -> params: ")
            if not sep:
                continue
            method = "POST" if url_part.endswith(" [POST]") else "GET"
            url = (url_part[: -len(" [POST]")] if method == "POST" else url_part).strip()
            for p in (x.strip() for x in rest.split(",")):
                if p:
                    add(url, method, p, brute_name)

    params_file = loot_dir / "params.txt"
    for line in runner.read_lines(params_file):
        m = _PARAMS_LINE.match(line.strip())
        if not m:
            continue
        name, _src, where = m.groups()
        if not where.startswith(("http://", "https://")):
            continue
        add(where, "GET", name, "params.txt")

    return out


def _probe_endpoint(session, ep: dict, timeout: int) -> dict:
    """One anonymous GET, no cookies, no stored auth of any kind, redirects
    NOT followed (deliberately single-hop: a 3xx to a login page is itself
    the signal this classifies on, and auto-following it would just swap
    that clean signal for the login page's own 200 body). Classifies the
    result into a definitive auth_required verdict rather than a raw status
    code, so the report never has to guess what a number meant."""
    try:
        resp = session.get(ep["url"], timeout=timeout, allow_redirects=False)
    except Exception as exc:
        return {**ep, "status": None, "auth_required": "unclear", "note": f"request error: {exc}"}

    status = resp.status_code
    if status in (401, 403):
        return {**ep, "status": status, "auth_required": "yes", "note": f"HTTP {status}"}
    if 300 <= status < 400:
        location = resp.headers.get("Location", "")
        if LOGIN_REDIRECT_RE.search(location):
            return {**ep, "status": status, "auth_required": "yes", "note": f"redirects to {location}"}
        return {**ep, "status": status, "auth_required": "unclear", "note": f"redirects to {location or '(no Location)'}"}
    if status == 200:
        ctype = resp.headers.get("Content-Type", "")
        body_sample = ""
        try:
            body_sample = resp.text[:500]
        except Exception:
            pass
        if LOGIN_REDIRECT_RE.search(body_sample[:200]):
            return {**ep, "status": status, "auth_required": "unclear", "note": "200 but body looks like a login page"}
        return {**ep, "status": status, "auth_required": "no", "note": f"200 {ctype}".strip()}
    if 500 <= status < 600:
        return {**ep, "status": status, "auth_required": "unclear", "note": f"HTTP {status} (server error)"}
    return {**ep, "status": status, "auth_required": "unclear", "note": f"HTTP {status}"}


def run_stage6c(engagement_root: Path, *, timeout: int = 15) -> StageResult:
    stage = StageResult(stage="Stage 6c — Attack Surface Mapping")
    loot_dir = engagement_root / "Loot"
    hosts = runner.read_lines(engagement_root / "subdomain" / "INSCOPE_domain.txt")
    if not hosts:
        stage.add(ToolResult(tool="attack-surface", ran=False, error="INSCOPE_domain.txt is empty"))
        return stage

    endpoints = _load_endpoints(loot_dir, hosts)
    if not endpoints:
        stage.add(ToolResult(tool="attack-surface", ran=False,
                             error="no endpoints found in Loot/arjun.txt or Loot/params.txt"))
        return stage

    truncated = len(endpoints) > MAX_ENDPOINTS
    endpoints = endpoints[:MAX_ENDPOINTS]

    session = runner.http_session()
    results = []
    for ep in endpoints:
        if ep["method"] == "POST":
            results.append({**ep, "status": None, "auth_required": "not_tested",
                            "note": "POST endpoints are never anonymously probed here "
                                    "(no safe request body to send; see module docstring)"})
            continue
        if RISKY_PATH_RE.search(ep["url"]):
            results.append({**ep, "status": None, "auth_required": "not_tested",
                            "note": "skipped — logout/delete-style path"})
            continue
        results.append(_probe_endpoint(session, ep, timeout))

    out_json = engagement_root / "Loot" / "api_endpoints.json"
    out_json.write_text(json.dumps(results, indent=2), encoding="utf-8")

    lines = [
        "UNDERTOW Stage 6c -- API endpoint inventory + anonymous-access probe",
        f"endpoints tested: {len(results)}" + (" (truncated, see MAX_ENDPOINTS)" if truncated else ""),
        "auth_required: yes (401/403 or login redirect) | no (200 with data, no auth signal at all -- "
        "worth a manual look if the path looks sensitive) | unclear (ambiguous response) | "
        "not_tested (POST, or a logout/delete-style path -- never probed anonymously here)",
        "=" * 70, "",
    ]
    for r in results:
        lines.append(f"{r['method']:<4} {r['url']}")
        lines.append(f"  params: {', '.join(r['params'])}  source: {r['source']}")
        lines.append(f"  auth_required: {r['auth_required']}  ({r['note']})")
        lines.append("")
    out_txt = engagement_root / "Loot" / "api_endpoints.txt"
    runner.write_lines(out_txt, lines)

    no_auth = sum(1 for r in results if r["auth_required"] == "no")
    stage.add(ToolResult(tool="attack-surface", ran=True, outfile=out_json, lines=len(results),
                         detail=f"{no_auth} endpoint(s) returned data with no auth signal"))
    stage.outputs["api_endpoints"] = out_json
    return stage
