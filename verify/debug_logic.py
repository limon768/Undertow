#!/usr/bin/env python3
"""verify/debug_logic.py -- debug-endpoint / logic-flaw verification (PLACEHOLDER).

    python3 verify/debug_logic.py <engagement_folder>

Same explicitly-invoked pattern as verify/xss.py and verify/sqli.py. This
file is a placeholder: it enumerates this class's candidates (scope-gated
via common.load_candidates) and records them with verdict "not_implemented"
-- it sends NO requests yet.

Planned methodology when implemented:
  - debug-surface confirmation against the Stage 5 dangerous-path manifest:
    a debug endpoint is confirmed only when it returns verifiably internal
    data (stack traces, env keys, config values), never on a bare 200
  - logic-flaw candidates (gf's debug_logic pattern) are mostly
    app-specific; the pass will classify rather than exploit: reachable
    debug surface -> confirmed, reachable-but-empty -> recorded, ambiguous
    -> needs_manual_review
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/debug_logic.py", description="debug/logic-flaw verification (placeholder)")
    ap.add_argument("engagement_folder")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/debug_logic.py is a PLACEHOLDER -- it enumerates candidates and")
    print("[!] writes them out, but sends no requests yet.")
    print("[!] When implemented it will be active testing: confirm the engagement's")
    print("[!] authorization covers exploitation, not just recon.\n")

    hosts = common.inscope_hosts(root)
    candidates = common.load_candidates(root, "debug_logic", hosts)
    rows = [{
        "url": c.url, "param": c.param, "method": c.method, "source": c.source,
        "confirmed": False, "verdict": "not_implemented", "poc_curl": None,
    } for c in candidates]

    out_json = root / "Loot" / "debug_logic_verification.json"
    out_txt = root / "Loot" / "debug_logic_verification.txt"
    out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "UNDERTOW verify/debug_logic.py -- PLACEHOLDER (no requests sent)",
        f"engagement: {root}",
        f"candidates queued for this class: {len(rows)}",
        "",
        "Planned: internal-data-signature confirmation for debug surfaces",
        "(stack traces/env keys/config), classify-not-exploit for logic flaws.",
        "=" * 70,
        "",
    ]
    for r in rows:
        lines.append(f"{r['method']} {r['url']}  param={r['param']}  (source: {r['source']})")
    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"[*] {len(rows)} candidate(s) queued for debug/logic verification (no requests sent)")
    print(f"wrote {out_txt}")
    print(f"wrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
