#!/usr/bin/env python3
"""verify/lfi.py -- LFI / path-traversal verification (PLACEHOLDER).

    python3 verify/lfi.py <engagement_folder>

Same explicitly-invoked pattern as verify/xss.py and verify/sqli.py (see
verify/common.py's docstring and CLAUDE.md's "verify/" section). This file
is a placeholder: it enumerates this class's candidates from the engagement's
own recon output (scope-gated via common.load_candidates) and records them
with verdict "not_implemented" -- it sends NO payloads yet.

Planned methodology when implemented (per class conventions):
  - alias-aware traversal probes against each candidate param (name/file/
    path/doc/page/template/lang/image/filename -- the aliases gf's lfi
    pattern and Stage 6b already collect), one request each
  - payload ladder: ../ sequences, ....// normalization bypasses, encoding
    variants (%2e%2e%2f, ..%252f), absolute paths, and known-file canaries
    (/etc/passwd-style, webroot files) -- confirmed only on a distinctive
    known-file signature in the response, never on a bare 200
  - a control request per candidate (benign value) so soft-404 apps that
    return 200 for everything can't false-positive
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/lfi.py", description="LFI/path-traversal verification (placeholder)")
    ap.add_argument("engagement_folder")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/lfi.py is a PLACEHOLDER -- it enumerates candidates and")
    print("[!] writes them out, but sends no traversal payloads yet.")
    print("[!] When implemented it will be active testing: confirm the engagement's")
    print("[!] authorization covers exploitation, not just recon.\n")

    hosts = common.inscope_hosts(root)
    candidates = common.load_candidates(root, "lfi", hosts)
    rows = [{
        "url": c.url, "param": c.param, "method": c.method, "source": c.source,
        "confirmed": False, "verdict": "not_implemented", "poc_curl": None,
    } for c in candidates]

    out_json = root / "Loot" / "lfi_verification.json"
    out_txt = root / "Loot" / "lfi_verification.txt"
    out_json.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    lines = [
        "UNDERTOW verify/lfi.py -- PLACEHOLDER (no payloads sent)",
        f"engagement: {root}",
        f"candidates queued for this class: {len(rows)}",
        "",
        "Planned: alias-aware traversal probes with a per-candidate control",
        "request and known-file-signature confirmation. See the module docstring.",
        "=" * 70,
        "",
    ]
    for r in rows:
        lines.append(f"{r['method']} {r['url']}  param={r['param']}  (source: {r['source']})")
    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"[*] {len(rows)} candidate(s) queued for LFI verification (no payloads sent)")
    print(f"wrote {out_txt}")
    print(f"wrote {out_json}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
