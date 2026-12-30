#!/usr/bin/env python3
"""verify/ssrf.py -- SSRF verification (PLACEHOLDER).

    python3 verify/ssrf.py <engagement_folder>

Same explicitly-invoked pattern as verify/xss.py and verify/sqli.py. This
file is a placeholder: it enumerates this class's candidates (scope-gated
via common.load_candidates) and records them with verdict "not_implemented"
-- it sends NO payloads yet.

Planned methodology when implemented:
  - probe each candidate param (url/feed/webhook/dest/proxy/site/callback/
    host/target aliases) with loopback + metadata-style targets and require
    a distinct canned-content signature back; a bare 200 or timeout is never
    confirmation
  - webhook-registration style blind SSRF (POST + list-check) where the
    recon shows a registerable webhook endpoint
  - a control request per candidate; egress is only ever pointed at the
    engagement's own in-scope loopback, never third-party hosts
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/ssrf.py", description="SSRF verification (placeholder)")
    ap.add_argument("engagement_folder")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/ssrf.py is a PLACEHOLDER -- it enumerates candidates and")
    print("[!] writes them out, but sends no fetch payloads yet.")
    print("[!] When implemented it will be active testing: confirm the engagement's")
    print("[!] authorization covers exploitation, not just recon.\n")

    hosts = common.inscope_hosts(root)
    candidates = common.load_candidates(root, "ssrf", hosts)
    rows = [{
        "url": c.url, "param": c.param, "method": c.method, "source": c.source,
        "confirmed": False, "verdict": "not_implemented", "poc_curl": None,
    } for c in candidates]

    out_json = root / "Loot" / "ssrf_verification.json"
    out_txt = root / "Loot" / "ssrf_verification.txt"
    out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "UNDERTOW verify/ssrf.py -- PLACEHOLDER (no payloads sent)",
        f"engagement: {root}",
        f"candidates queued for this class: {len(rows)}",
        "",
        "Planned: loopback/metadata-style fetch probes with canned-content",
        "signature confirmation and per-candidate controls; in-scope loopback",
        "only, never third-party egress. See the module docstring.",
        "=" * 70,
        "",
    ]
    for r in rows:
        lines.append(f"{r['method']} {r['url']}  param={r['param']}  (source: {r['source']})")
    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"[*] {len(rows)} candidate(s) queued for SSRF verification (no payloads sent)")
    print(f"wrote {out_txt}")
    print(f"wrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
