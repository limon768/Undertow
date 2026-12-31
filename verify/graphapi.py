#!/usr/bin/env python3
"""verify/graphapi.py -- GraphQL API abuse verification against an UNDERTOW
engagement's own recon output.

    python3 verify/graphapi.py <engagement_folder> [--timeout 10]
                               [--delay 0.2] [--cookie COOKIE]
                               [--header 'Name: Value']

Same explicitly-invoked, scope-gated pattern as the other verify/ classes.
It sends live GraphQL queries at in-scope hosts -- confirm the engagement's
authorization covers active testing first.

Methodology:

  1. Discovery: GraphQL-looking endpoints from the engagement's recon
     (the candidate pool's `query` param rows + any graphql/graphiql URL in
     the merged URL pool), deduped to endpoints.

  2. Introspection: a `__schema` query per endpoint. CONFIRMED only when a
     real schema comes back -- `data.__schema.types` with named types and at
     least one OBJECT type carrying fields. Error-shaped JSON or a HTML
     console page is never confirmation.

  3. Unauthorized data queries: for each root query field declared by the
     introspection schema (users / shipments / articles / ...), a query
     selecting that field's scalar subfields is sent anonymously. A row is
     CONFIRMED when the response returns non-empty record data for the field
     (`data.<field>` list/dict with records) -- distinct per-field content,
     never a bare 200. Sensitive keys in the returned records (email,
     token, password, ...) are noted in the evidence.

  Batching / alias-amplification / deep-nesting probes are deliberately OUT
  of scope for automation -- they are DoS-shaped and stay a manual decision
  (same reasoning as nuclei/nikto being opt-in in the main pipeline).

Output: Loot/verification/graphapi/graphapi_verification.txt + .json + an
overview all_findings.html plus one poc.html folder per confirmed finding.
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


INTROSPECTION_QUERY = (
    "{ __schema { queryType { name } types { name kind "
    "fields { name type { kind name ofType { kind name ofType { kind name } } } } "
    "} } }"
)
SENSITIVE_RECORD_KEY_RE = re.compile(
    r"^(?:password|passwd|secret|api[_-]?token|access[_-]?token|reset[_-]?token|"
    r"token|email|phone|address|ssn|credit[_-]?card|full[_-]?name)$", re.IGNORECASE)
_SCALAR_TYPES = {"ID", "String", "Int", "Float", "Boolean"}


def _named_type(type_ref: dict | None) -> str:
    cur = type_ref or {}
    while isinstance(cur, dict):
        if cur.get("name"):
            return str(cur["name"])
        cur = cur.get("ofType")
    return ""


def _send_graphql(session, endpoint: str, query: str, hosts: set[str], timeout: float):
    """POST JSON first (canonical), GET ?query= fallback. Returns (parsed,
    raw_text, error)."""
    if not common.is_inscope_url(endpoint, hosts):
        return None, "", "off-scope endpoint"
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    try:
        resp = session.post(endpoint, json={"query": query}, headers=headers,
                            timeout=timeout)
        try:
            parsed = resp.json()
        except ValueError:
            parsed = None
        if isinstance(parsed, dict):
            return parsed, resp.text, None
        # fallback: some GraphQL endpoints are GET-only
        parts = urlsplit(endpoint)
        get_url = urlunsplit(parts._replace(
            query=(parts.query + "&" if parts.query else "") + "query=" + quote(query, safe="")))
        resp2 = session.get(get_url, timeout=timeout)
        try:
            parsed2 = resp2.json()
        except ValueError:
            parsed2 = None
        if isinstance(parsed2, dict):
            return parsed2, resp2.text, None
        return None, resp.text, "non-JSON GraphQL response"
    except (requests.exceptions.RequestException, ValueError) as exc:
        return None, "", str(exc)


def _endpoints(root: Path, hosts: set[str], candidates: list["common.Candidate"]) -> list[str]:
    urls: list[str] = []
    seen: set[str] = set()

    def add(url: str) -> None:
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        if not common.is_inscope_url(url, hosts):
            return
        base = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        if base not in seen:
            seen.add(base)
            urls.append(base)

    for c in candidates:
        if "graphql" in c.url.lower() or "graphiql" in c.url.lower():
            add(c.url)
    urls_file = root / "Loot" / "urls.txt"
    if urls_file.is_file():
        for line in urls_file.read_text(errors="replace").splitlines():
            line = line.strip()
            if line and ("graphql" in line.lower() or "graphiql" in line.lower()):
                add(line)
    return urls


def build_poc_curl(endpoint: str, query: str) -> str:
    payload = json.dumps({"query": query})
    return (f"curl -sk -X POST -H 'Content-Type: application/json' "
            f"-d {shlex.quote(payload)} {shlex.quote(endpoint)}")


def build_poc_html(endpoint: str, row: dict, poc_url: str) -> str:
    host = urlsplit(endpoint).hostname or endpoint
    esc_url = html.escape(endpoint)
    esc_curl = html.escape(row["poc_curl"])
    esc_sig = html.escape(str(row.get("evidence_signature") or ""))
    esc_payload = html.escape(str(row.get("evidence_payload") or ""))
    kind = row.get("evidence_name")
    if kind == "introspection_enabled":
        description = (
            f"The GraphQL endpoint {esc_url} answers unauthenticated introspection queries: "
            f"a `__schema` request returned the full schema ({esc_sig})."
        )
        impact = (
            "Full introspection exposes every query/mutation/type/field the API supports, "
            "handing an attacker a complete map of the data model to target with unauthorized "
            "data queries."
        )
    else:
        description = (
            f"The GraphQL endpoint {esc_url} returns protected-looking data anonymously for "
            f"its own `<code>{html.escape(str(row.get('param') or ''))}</code>` root query: "
            f"{esc_sig}"
        )
        impact = (
            "An unauthenticated attacker can query the GraphQL API for records that should "
            "require authorization -- exposing user, shipment or other business data (and "
            "potentially credentials/tokens) directly."
        )
    steps = [
        "Run the PoC command above from a terminal with network access to the target "
        "(reproduces the confirming GraphQL request standalone).",
        "Observe the GraphQL response in the `data` field.",
    ]
    environment = [
        "curl (or any HTTP client)",
        f"Target: {html.escape(host)}",
        f"Query: {esc_payload[:180]}",
    ]
    return common.render_poc_html(
        title=f"GraphQL API Abuse PoC - {host}",
        vuln_type="GraphQL API Abuse (introspection / unauthorized query)",
        target=host, source=row.get("source", ""), method="POST",
        param=row.get("param", "(query)"),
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
    <div class="title">POST {html.escape(r.get("url", ""))} — <code>{html.escape(str(r.get('param') or ''))}</code></div>
    <div class="meta">source {html.escape(str(r.get("source", "")))}</div>
    <div class="payload"><code>{html.escape(str(r.get("evidence_payload") or ""))}</code></div>
    <div class="payload"><code>{html.escape(str(r.get("evidence_signature") or ""))}</code></div>
    <div class="payload"><code>{html.escape(str(r.get("poc_curl") or ""))}</code></div>
    <div class="actions">{"".join(actions)}</div>
  </div>""")
    body = "".join(cards) if cards else '<div class="empty">no confirmed GraphQL abuse findings</div>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UNDERTOW — confirmed GraphQL API abuse findings</title>
<style>{ALL_FINDINGS_CSS}</style></head>
<body>
<header><h1>UNDERTOW — confirmed GraphQL API abuse findings</h1>
<div class="sub">{html.escape(str(root))}</div></header>
<main>
<div class="stats">{len(confirmed)} confirmed finding(s) of {len(rows)} row(s) tested</div>
{body}
</main></body></html>
"""


def _safe_text(s: str) -> str:
    return "".join(c if c in ("\n", "\t") or ord(c) >= 32 else f"\\x{ord(c):02x}" for c in s)


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/graphapi.py", description=__doc__.splitlines()[0])
    ap.add_argument("engagement_folder")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--delay", type=float, default=0.2)
    ap.add_argument("--cookie", metavar="COOKIE",
                    help="session Cookie header value (for authenticated GraphQL endpoints)")
    ap.add_argument("--header", action="append", metavar="NAME:VALUE",
                    help="extra request header (repeatable)")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/graphapi.py sends live GraphQL queries at in-scope hosts.")
    print("[!] Confirm this engagement's authorization covers active exploitation")
    print("[!] testing, not just recon, before continuing.\n")

    hosts = common.inscope_hosts(root)
    session = common.build_session(args.cookie, args.header)
    all_cands = common.load_candidates(root, "graphapi", hosts)
    endpoints = _endpoints(root, hosts, all_cands)
    if not endpoints:
        print("no GraphQL-looking endpoints found in the recon output -- nothing to verify.")
        return 0
    print(f"[*] GraphQL endpoint(s) to test: {len(endpoints)} "
          f"({', '.join(endpoints[:5])})")

    report_rows: list[dict] = []
    finding_index = 0

    def add_confirmed(endpoint: str, param: str, technique: str,
                      evidence_name: str, payload: str, signature: str,
                      query: str) -> dict:
        nonlocal finding_index
        finding_index += 1
        host = urlsplit(endpoint).hostname or endpoint
        finding_dir = common.finding_folder(root, "graphapi", finding_index,
                                            host, param or "query")
        row = {
            "url": endpoint, "param": param, "method": "POST",
            "source": "graphql-discovery", "confirmed": True,
            "verdict": "confirmed_graphql", "technique": technique,
            "evidence_name": evidence_name,
            "evidence_payload": query, "evidence_signature": signature,
            "poc_curl": build_poc_curl(endpoint, query), "poc_url": endpoint,
            "screenshot": None, "poc_html": None,
        }
        poc_path = finding_dir / "poc.html"
        poc_path.write_text(build_poc_html(endpoint, row, endpoint), encoding="utf-8")
        row["poc_html"] = str(poc_path.relative_to(root)).replace("\\", "/")
        return row

    for endpoint in endpoints:
        print(f"[endpoint] {endpoint}")
        time.sleep(args.delay)
        parsed, _raw, err = _send_graphql(session, endpoint, INTROSPECTION_QUERY,
                                          hosts, args.timeout)
        if err or not isinstance(parsed, dict):
            report_rows.append({"url": endpoint, "param": "(query)", "method": "POST",
                                "source": "graphql-discovery", "confirmed": False,
                                "verdict": "no_signal", "error": err or "non-JSON response"})
            print(f"    -> no GraphQL JSON response ({err or 'non-JSON'})")
            continue
        data = parsed.get("data") if isinstance(parsed.get("data"), dict) else None
        schema = data.get("__schema") if isinstance(data, dict) else None
        types = schema.get("types") if isinstance(schema, dict) else None
        named_types = [t for t in types if isinstance(t, dict) and t.get("name")] \
            if isinstance(types, list) else []
        object_types = [t for t in named_types
                        if str(t.get("kind", "")).upper() == "OBJECT" and t.get("fields")]
        if not schema or not named_types or not object_types:
            report_rows.append({"url": endpoint, "param": "(query)", "method": "POST",
                                "source": "graphql-discovery", "confirmed": False,
                                "verdict": "no_signal", "error": "no introspection schema"})
            print("    -> introspection not available / error-shaped JSON (no confirmation)")
            continue

        type_names = sorted(t["name"] for t in named_types)
        row = add_confirmed(
            endpoint, "(query)", "graphql_introspection", "introspection_enabled",
            INTROSPECTION_QUERY,
            f"introspection returned {len(named_types)} named types "
            f"({', '.join(type_names[:10])}{', ...' if len(type_names) > 10 else ''})",
            INTROSPECTION_QUERY)
        report_rows.append(row)
        print(f"    -> CONFIRMED introspection: {len(named_types)} types "
              f"({', '.join(type_names[:8])})")

        # ---- anonymous data queries for the schema's root query fields
        query_type_name = ((schema.get("queryType") or {}).get("name")
                           if isinstance(schema.get("queryType"), dict) else None)
        types_by_name = {t["name"]: t for t in named_types}
        query_type = types_by_name.get(query_type_name or "Query")
        root_fields = (query_type or {}).get("fields") or []
        for field in root_fields[:8]:
            if not isinstance(field, dict) or not field.get("name"):
                continue
            fname = field["name"]
            ret_name = _named_type(field.get("type"))
            ret_type = types_by_name.get(ret_name) or {}
            sub_fields = [sf["name"] for sf in (ret_type.get("fields") or [])
                          if isinstance(sf, dict) and sf.get("name")]
            selection = " ".join(sub_fields[:8])
            query = f"{{ {fname} {{ {selection} }} }}" if selection else f"{{ {fname} }}"
            time.sleep(args.delay)
            fparsed, _fraw, ferr = _send_graphql(session, endpoint, query,
                                                 hosts, args.timeout)
            if ferr or not isinstance(fparsed, dict):
                report_rows.append({"url": endpoint, "param": fname, "method": "POST",
                                    "source": "graphql-discovery", "confirmed": False,
                                    "verdict": "no_signal",
                                    "evidence_payload": query})
                print(f"    [query] {fname}: no JSON response ({ferr or 'non-JSON'})")
                continue
            fdata = fparsed.get("data") if isinstance(fparsed.get("data"), dict) else None
            value = fdata.get(fname) if isinstance(fdata, dict) else None
            records = value if isinstance(value, list) else ([value] if isinstance(value, dict) else [])
            records = [r for r in records if isinstance(r, dict)]
            if not records:
                report_rows.append({"url": endpoint, "param": fname, "method": "POST",
                                    "source": "graphql-discovery", "confirmed": False,
                                    "verdict": "no_signal",
                                    "evidence_payload": query})
                print(f"    [query] {fname}: no record data")
                continue
            record_keys = sorted({k for r in records[:5] for k in r.keys()})
            sensitive = sorted({k for k in record_keys
                                if SENSITIVE_RECORD_KEY_RE.match(str(k))})
            sig = (f"anonymous query returned {len(records)} {fname} record(s); "
                   f"fields: {', '.join(record_keys[:8])}"
                   + (f"; sensitive fields exposed: {', '.join(sensitive)}"
                      if sensitive else ""))
            row = add_confirmed(endpoint, fname, "graphql_data_query",
                                "unauthenticated_graphql_query", query, sig, query)
            report_rows.append(row)
            print(f"    [query] {fname}: CONFIRMED — {sig}")
            print(f"       PoC page: {row['poc_html']}")

    out_dir = root / "Loot" / "verification" / "graphapi"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "graphapi_verification.json"
    out_txt = out_dir / "graphapi_verification.txt"
    all_html = out_dir / "all_findings.html"
    out_json.write_text(json.dumps(report_rows, indent=2), encoding="utf-8")
    all_html.write_text(build_all_findings_html(root, report_rows), encoding="utf-8")

    lines = [
        "UNDERTOW verify/graphapi.py -- GraphQL API abuse verification",
        f"engagement: {root}",
        f"rows: {len(report_rows)} | confirmed: "
        f"{sum(1 for r in report_rows if r.get('confirmed'))}",
        "",
        "Verdicts: confirmed_graphql (real introspection schema returned, or an anonymous "
        "root-field query returned non-empty record data) | no_signal.",
        "Batching / alias-amplification / deep-nesting probing deliberately excluded (DoS-shaped).",
        "=" * 70,
        "",
    ]
    for row in report_rows:
        lines.append(f"URL: {row['url']}")
        lines.append(f"  param={row['param']} method={row.get('method')} source={row['source']}")
        if row.get("error"):
            lines.append(f"  note: {_safe_text(row['error'])}")
        lines.append(f"  verdict: {row['verdict']}")
        if row.get("confirmed"):
            lines.append(f"  CONFIRMED ({row['evidence_name']}): "
                         f"{_safe_text(str(row.get('evidence_payload')))[:200]}")
            lines.append(f"  evidence: {_safe_text(str(row.get('evidence_signature')))}")
            lines.append(f"  PoC: {row['poc_curl']}")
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
