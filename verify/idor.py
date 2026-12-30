#!/usr/bin/env python3
"""verify/idor.py -- IDOR / broken-access-control verification (PLACEHOLDER).

    python3 verify/idor.py <engagement_folder>

Same explicitly-invoked pattern as verify/xss.py and verify/sqli.py. This
file is a placeholder: it enumerates this class's candidates (scope-gated
via common.load_candidates) and records them with verdict "not_implemented"
-- it sends NO requests yet.

Planned methodology when implemented -- this class is the hardest to
automate honestly because most IDOR requires an authenticated session to
mean anything:
  - unauthenticated object-reference swapping on endpoints Stage 6c already
    probed (api_endpoints.json's auth_required=="no" rows): swap ids/emails/
    usernames for a second known object and require DISTINCT content per
    object (a real per-object read), never just a 200
  - authenticated IDOR needs credentials the tool deliberately does not
    hold -- those candidates will be exported as a manual checklist with
    the exact two-account test recipe, never "confirmed" blind
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/idor.py", description="IDOR/access-control verification (placeholder)")
    ap.add_argument("engagement_folder")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/idor.py is a PLACEHOLDER -- it enumerates candidates and")
    print("[!] writes them out, but sends no requests yet.")
    print("[!] When implemented it will be active testing: confirm the engagement's")
    print("[!] authorization covers exploitation, not just recon.\n")

    hosts = common.inscope_hosts(root)
    candidates = common.load_candidates(root, "idor", hosts)
    rows = [{
        "url": c.url, "param": c.param, "method": c.method, "source": c.source,
        "confirmed": False, "verdict": "not_implemented", "poc_curl": None,
    } for c in candidates]

    out_json = root / "Loot" / "idor_verification.json"
    out_txt = root / "Loot" / "idor_verification.txt"
    out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "UNDERTOW verify/idor.py -- PLACEHOLDER (no requests sent)",
        f"engagement: {root}",
        f"candidates queued for this class: {len(rows)}",
        "",
        "Planned: unauthenticated object-swap with distinct-content",
        "confirmation; authenticated IDOR exported as a manual two-account",
        "checklist (the tool holds no credentials by design).",
        "=" * 70,
        "",
    ]
    for r in rows:
        lines.append(f"{r['method']} {r['url']}  param={r['param']}  (source: {r['source']})")
    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"[*] {len(rows)} candidate(s) queued for IDOR verification (no requests sent)")
    print(f"wrote {out_txt}")
    print(f"wrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
