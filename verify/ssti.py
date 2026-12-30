#!/usr/bin/env python3
"""verify/ssti.py -- template-injection verification (PLACEHOLDER).

    python3 verify/ssti.py <engagement_folder>

Same explicitly-invoked pattern as verify/xss.py and verify/sqli.py. This
file is a placeholder: it enumerates this class's candidates (scope-gated
via common.load_candidates) and records them with verdict "not_implemented"
-- it sends NO payloads yet.

Planned methodology when implemented:
  - the knowledge.py SSTI engine matrix drives the probes: send each
    engine's evaluation canary ({{7*7}}, ${7*7}, <%= 7*7 %>, #{7*7}, ...)
    and require the EVALUATED result (49) in the response -- an engine is
    only "confirmed" when its specific arithmetic shows up, never on error
    text or reflection alone
  - engine-confirmation then chains to the engine's known read-only
    extraction expressions for a PoC (same never-auto-exploit discipline as
    everywhere else: no file writes, no server-side template payloads that
    could mutate state)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/ssti.py", description="SSTI verification (placeholder)")
    ap.add_argument("engagement_folder")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/ssti.py is a PLACEHOLDER -- it enumerates candidates and")
    print("[!] writes them out, but sends no template payloads yet.")
    print("[!] When implemented it will be active testing: confirm the engagement's")
    print("[!] authorization covers exploitation, not just recon.\n")

    hosts = common.inscope_hosts(root)
    candidates = common.load_candidates(root, "ssti", hosts)
    rows = [{
        "url": c.url, "param": c.param, "method": c.method, "source": c.source,
        "confirmed": False, "verdict": "not_implemented", "poc_curl": None,
    } for c in candidates]

    out_json = root / "Loot" / "ssti_verification.json"
    out_txt = root / "Loot" / "ssti_verification.txt"
    out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "UNDERTOW verify/ssti.py -- PLACEHOLDER (no payloads sent)",
        f"engagement: {root}",
        f"candidates queued for this class: {len(rows)}",
        "",
        "Planned: knowledge.py engine-matrix evaluation canaries confirmed",
        "on the evaluated result only (49 for 7*7), never on error text.",
        "=" * 70,
        "",
    ]
    for r in rows:
        lines.append(f"{r['method']} {r['url']}  param={r['param']}  (source: {r['source']})")
    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"[*] {len(rows)} candidate(s) queued for SSTI verification (no payloads sent)")
    print(f"wrote {out_txt}")
    print(f"wrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
