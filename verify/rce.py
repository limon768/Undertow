#!/usr/bin/env python3
"""verify/rce.py -- command-injection / RCE verification (PLACEHOLDER).

    python3 verify/rce.py <engagement_folder>

Same explicitly-invoked pattern as verify/xss.py and verify/sqli.py. This
file is a placeholder: it enumerates this class's candidates (scope-gated
via common.load_candidates) and records them with verdict "not_implemented"
-- it sends NO payloads yet.

Planned methodology when implemented -- the highest-care class in verify/:
  - delay-based canaries (a sleep-style payload vs a zero-delay control,
    same repeat+margin discipline as sqli.py's time tier) so confirmation
    never depends on executing anything destructive
  - marker-output probes where a delay is ambiguous, checked for an exact
    marker echo that a stock response could never contain
  - NEVER destructive or state-changing payloads: no rm/del/drop/kill, no
    writes, same read-only guarantee the rest of verify/ carries
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/rce.py", description="command-injection verification (placeholder)")
    ap.add_argument("engagement_folder")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/rce.py is a PLACEHOLDER -- it enumerates candidates and")
    print("[!] writes them out, but sends no injection payloads yet.")
    print("[!] When implemented it will be active testing: confirm the engagement's")
    print("[!] authorization covers exploitation, not just recon.\n")

    hosts = common.inscope_hosts(root)
    candidates = common.load_candidates(root, "rce", hosts)
    rows = [{
        "url": c.url, "param": c.param, "method": c.method, "source": c.source,
        "confirmed": False, "verdict": "not_implemented", "poc_curl": None,
    } for c in candidates]

    out_json = root / "Loot" / "rce_verification.json"
    out_txt = root / "Loot" / "rce_verification.txt"
    out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "UNDERTOW verify/rce.py -- PLACEHOLDER (no payloads sent)",
        f"engagement: {root}",
        f"candidates queued for this class: {len(rows)}",
        "",
        "Planned: delay-canary + marker-echo confirmation only; strictly",
        "non-destructive payloads, never state-changing commands.",
        "=" * 70,
        "",
    ]
    for r in rows:
        lines.append(f"{r['method']} {r['url']}  param={r['param']}  (source: {r['source']})")
    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"[*] {len(rows)} candidate(s) queued for RCE verification (no payloads sent)")
    print(f"wrote {out_txt}")
    print(f"wrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
