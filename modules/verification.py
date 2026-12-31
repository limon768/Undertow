"""Runs the verify/ suite from inside an `undertow --verify` run.

`verify/` stays the separate, explicitly-invoked active-testing layer by
design (absolute rule 5: a default pipeline run never fires exploit
payloads). `--verify` is the operator's opt-in to run every class's verifier
against the engagement folder right after recon/grading, and then re-render
the report so the Active Verification tab is populated.
"""
from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

# Order every --verify run follows; each entry is the verify/<class>.py stem.
VERIFY_CLASSES = (
    "xss", "sqli", "lfi", "ssrf", "ssti",
    "redirect", "idor", "rce", "debug_logic", "graphapi",
)

REPO_ROOT = Path(__file__).parent.parent


def build_command(vclass: str, root: Path, *, cookie: str | None = None,
                  headers: list[str] | None = None, slow: bool = False) -> list[str]:
    """argv for one verify/<class>.py run with the flags that class accepts."""
    script = REPO_ROOT / "verify" / f"{vclass}.py"
    cmd = [sys.executable, str(script), str(root)]
    # Classes that accept operator-supplied auth (--cookie/--header).
    auth_classes = {"xss", "idor", "debug_logic", "graphapi"}
    if vclass == "xss":
        # stored-XSS tier submits marker payloads to discovered POST forms
        # (content/support forms, never login/password forms)
        cmd.append("--stored")
    if vclass in ("sqli", "rce") and not slow:
        # time-based sleep tiers are slow/noisy -- skipped unless --verify-slow
        cmd.append("--no-time")
    if vclass in auth_classes:
        if cookie:
            cmd += ["--cookie", cookie]
        for header in headers or []:
            cmd += ["--header", header]
    return cmd


def build_commands(root: Path, *, cookie: str | None = None,
                   headers: list[str] | None = None, slow: bool = False,
                   classes: list[str] | tuple[str, ...] | None = None
                   ) -> list[tuple[str, list[str]]]:
    """[(class, argv)] for every requested class (default: all, in order)."""
    wanted = classes or VERIFY_CLASSES
    return [(vclass, build_command(vclass, root, cookie=cookie, headers=headers, slow=slow))
            for vclass in wanted]


def run_verify_suite(root: Path, *, cookie: str | None = None,
                     headers: list[str] | None = None, slow: bool = False,
                     classes: list[str] | tuple[str, ...] | None = None
                     ) -> list[dict]:
    """Run every verify/ class as its own subprocess (stdout/stderr stream to
    the console, exactly like running the commands by hand). Returns
    [{class, returncode, seconds, error}]."""
    results: list[dict] = []
    for vclass, cmd in build_commands(root, cookie=cookie, headers=headers,
                                      slow=slow, classes=classes):
        script = REPO_ROOT / "verify" / f"{vclass}.py"
        print(f"\n{'=' * 70}\n[*] verify/{vclass}.py\n{'=' * 70}", flush=True)
        if not script.is_file():
            print(f"[!] verify/{vclass}.py is missing -- skipped")
            results.append({"class": vclass, "returncode": None,
                            "seconds": 0.0, "error": "script missing"})
            continue
        started = time.monotonic()
        try:
            proc = subprocess.run(cmd, check=False)
            results.append({"class": vclass, "returncode": proc.returncode,
                            "seconds": round(time.monotonic() - started, 1),
                            "error": None})
        except OSError as exc:
            print(f"[!] verify/{vclass}.py could not run: {exc}")
            results.append({"class": vclass, "returncode": None,
                            "seconds": round(time.monotonic() - started, 1),
                            "error": str(exc)})
    return results
