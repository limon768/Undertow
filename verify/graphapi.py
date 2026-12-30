#!/usr/bin/env python3
"""verify/graphapi.py -- GraphQL API abuse verification (PLACEHOLDER).

    python3 verify/graphapi.py <engagement_folder>

Same explicitly-invoked pattern as verify/xss.py and verify/sqli.py. This
file is a placeholder: it enumerates GraphQL-looking candidates from the
engagement's own recon output (scope-gated via common.load_candidates --
there is no gf "graphapi" class, so its candidates come from the arjun and
params.txt pools) and records them with verdict "not_implemented" -- it
sends NO queries yet.

Planned methodology when implemented:
  - introspection: a __schema probe per discovered GraphQL endpoint;
    confirmed only when a real schema (type/field names) comes back, never
    on error-shaped JSON
  - unauthorized data queries: attempt the schema's own queryable types
    anonymously and confirm on distinct per-type content
  - batching/depth-abuse probes stay OUT of scope for automation -- they
    are DoS-shaped and stay a manual decision, per the same reasoning that
    keeps nuclei/nikto opt-in in the main pipeline
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/graphapi.py", description="GraphQL abuse verification (placeholder)")
    ap.add_argument("engagement_folder")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/graphapi.py is a PLACEHOLDER -- it enumerates GraphQL-looking")
    print("[!] candidates and writes them out, but sends no queries yet.")
    print("[!] When implemented it will be active testing: confirm the engagement's")
    print("[!] authorization covers exploitation, not just recon.\n")

    hosts = common.inscope_hosts(root)
    all_cands = common.load_candidates(root, "graphapi", hosts)
    # no gf pattern for this class: keep only GraphQL-looking endpoints
    candidates = [c for c in all_cands if "graphql" in c.url.lower() or "graphiql" in c.url.lower()]
    rows = [{
        "url": c.url, "param": c.param, "method": c.method, "source": c.source,
        "confirmed": False, "verdict": "not_implemented", "poc_curl": None,
    } for c in candidates]

    out_json = root / "Loot" / "graphapi_verification.json"
    out_txt = root / "Loot" / "graphapi_verification.txt"
    out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "UNDERTOW verify/graphapi.py -- PLACEHOLDER (no queries sent)",
        f"engagement: {root}",
        f"GraphQL-looking candidates queued: {len(rows)}",
        "",
        "Planned: introspection-schema confirmation + anonymous per-type data",
        "queries; batching/depth abuse deliberately excluded (DoS-shaped).",
        "=" * 70,
        "",
    ]
    for r in rows:
        lines.append(f"{r['method']} {r['url']}  param={r['param']}  (source: {r['source']})")
    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"[*] {len(rows)} GraphQL-looking candidate(s) queued (no queries sent)")
    print(f"wrote {out_txt}")
    print(f"wrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
