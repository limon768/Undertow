#!/usr/bin/env python3
"""verify/redirect.py -- open-redirect verification (PLACEHOLDER).

    python3 verify/redirect.py <engagement_folder>

Same explicitly-invoked pattern as verify/xss.py and verify/sqli.py. This
file is a placeholder: it enumerates this class's candidates (scope-gated
via common.load_candidates) and records them with verdict "not_implemented"
-- it sends NO payloads yet.

Planned methodology when implemented:
  - send the classic redirect-param aliases (url/dest/next/return/returnUrl/
    returnTo/continue/r/u) with an in-scope marker host; confirmation
    requires a 3xx whose Location points at the marker, parsed -- never a
    bare "the page contains the value"
  - relative-vs-absolute and scheme-smuggling variants (//host, /\\host)
  - DOM redirects (window.location from a param) need the browser tier and
    will be marked needs_manual_review, not confirmed, by the requests-only
    pass
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/redirect.py", description="open-redirect verification (placeholder)")
    ap.add_argument("engagement_folder")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/redirect.py is a PLACEHOLDER -- it enumerates candidates and")
    print("[!] writes them out, but sends no redirect probes yet.")
    print("[!] When implemented it will be active testing: confirm the engagement's")
    print("[!] authorization covers exploitation, not just recon.\n")

    hosts = common.inscope_hosts(root)
    candidates = common.load_candidates(root, "redirect", hosts)
    rows = [{
        "url": c.url, "param": c.param, "method": c.method, "source": c.source,
        "confirmed": False, "verdict": "not_implemented", "poc_curl": None,
    } for c in candidates]

    out_json = root / "Loot" / "redirect_verification.json"
    out_txt = root / "Loot" / "redirect_verification.txt"
    out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "UNDERTOW verify/redirect.py -- PLACEHOLDER (no payloads sent)",
        f"engagement: {root}",
        f"candidates queued for this class: {len(rows)}",
        "",
        "Planned: marker-host Location confirmation (parsed 3xx target, never",
        "page-content matching), scheme-smuggling variants; DOM redirects",
        "routed to manual review. See the module docstring.",
        "=" * 70,
        "",
    ]
    for r in rows:
        lines.append(f"{r['method']} {r['url']}  param={r['param']}  (source: {r['source']})")
    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"[*] {len(rows)} candidate(s) queued for redirect verification (no payloads sent)")
    print(f"wrote {out_txt}")
    print(f"wrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
