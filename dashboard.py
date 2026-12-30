#!/usr/bin/env python3
"""UNDERTOW dashboard -- a local web control surface for the pipeline.

    python3 dashboard.py [target] [-C "Client Name"] [--port 8000] [--bind ADDR]

Launched with no target, the Run form starts empty and the operator types the
engagement details into it (program/client, target, scope, notes -- the same
inputs the CLI takes); launched with a target/-C, the form is pre-filled. It
wraps the exact same undertow.py invocation the CLI would run -- no separate
code path -- plus the verify/ tools, and streams their output live.

  Run tab       target + client/program + scope boxes (paste, not upload --
               the dashboard writes them to .dashboard/uploads/<runid>/ and
               passes absolute paths to the CLI) + notes (appended to the
               engagement's Note.txt once the run completes) + the common
               option flags, Start/Stop, and a live log pane.
  Findings tab every engagement folder on disk (auto-selects the active one):
               graded attack vectors with the report's severity/vtype
               visual language, plus the recon artifacts ("gadgets"):
               alive hosts, fingerprints, JS libraries, API endpoints with
               their anonymous-access verdicts, leaked-secret counts,
               gf candidate counts, screenshots, and the XSS/SQLi
               verification results when verify/ has been run. The full
               self-contained report.html is one click away.
  Settings tab API-key manager for .undertow.config -- shows which KNOWN_KEYS
               are configured and lets you add the missing ones (written to
               the file, so they persist for CLI runs too; values masked in
               the UI) -- plus persisted run defaults (timeout, extra ports,
               vuln-scan) that pre-fill the Run form.

Security model: this is a control surface that launches active scans. It has
no authentication by design -- bind it to the engagement network only
(--bind), never expose it beyond the box/LAN you test from, and prefer
127.0.0.1 when running it on the same machine you browse from.

Stdlib only: http.server + subprocess + json. One process at a time (a
pipeline run or a verify run, never both) -- the CLI itself moves an earlier
run's results into previous/<ts>/ when re-run, so concurrent runs against the
same engagement would corrupt each other.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
DASH_DIR = REPO_ROOT / ".dashboard"
UPLOAD_DIR = DASH_DIR / "uploads"
LOG_DIR = DASH_DIR / "logs"
SETTINGS_FILE = DASH_DIR / "settings.json"
CONFIG_FILE = REPO_ROOT / ".undertow.config"

# Mirrors modules/config.py -- kept as a local copy so the dashboard stays a
# standalone script exactly like verify/ (no modules/ import chain). If a new
# token is wired into config.py, add it here with a description.
KNOWN_KEYS = {
    "GITHUB_TOKEN": "Stage 1 github-subdomains passive source",
    "WPSCAN_API_TOKEN": "Stage 9 wpscan vulnerability-DB lookups (avoids rate-limiting)",
}
KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,40}$")
ENGAGEMENT_DIR_RE = re.compile(r"([A-Za-z0-9._-]+_\d{8})[/\\]")

# vtype slot order is FROZEN by the report design rule (8 categories, see
# modules/grading.py VTYPE_LABELS) -- the dashboard shares the same palette.
VTYPE_ORDER = ["secret", "misconfig", "takeover", "outdated", "tls", "access", "injection", "network"]


# --------------------------------------------------------------- run state

class RunState:
    """One active subprocess at a time: a pipeline run or a verify/ run."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.kind: str | None = None          # "pipeline" | "xss" | "sqli"
        self.cmd: list[str] = []
        self.runid: str | None = None
        self.engagement: str | None = None
        self.expected_engagement: str | None = None
        self.started_at: float | None = None
        self.exit_code: int | None = None
        self.lines: deque[tuple[int, str]] = deque(maxlen=30000)
        self.next_id = 1
        self.log_path: Path | None = None
        self.notes_pending: str = ""

    def running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def append(self, line: str) -> int:
        with self.lock:
            line_id = self.next_id
            self.next_id += 1
            self.lines.append((line_id, line))
            return line_id

    def snapshot(self, after: int = 0) -> dict:
        with self.lock:
            new = [[i, ln] for i, ln in self.lines if i > after]
            last = self.lines[-1][0] if self.lines else 0
            return {
                "running": self.running(),
                "kind": self.kind,
                "cmd": self.cmd,
                "engagement": self.engagement,
                "started_at": self.started_at,
                "exit_code": self.exit_code,
                "lines": new,
                "last": last,
            }


STATE = RunState()


def _reader(proc: subprocess.Popen, log_file) -> None:
    """Stream the subprocess's merged stdout into the in-memory log + file."""
    for raw in iter(proc.stdout.readline, ""):
        line = raw.rstrip("\r\n")
        STATE.append(line)
        if log_file:
            try:
                log_file.write(line + "\n")
                log_file.flush()
            except OSError:
                pass
        if STATE.engagement is None:
            m = ENGAGEMENT_DIR_RE.search(line)
            if m:
                candidate = REPO_ROOT / m.group(1)
                if candidate.is_dir():
                    STATE.engagement = m.group(1)
    proc.stdout.close()
    STATE.exit_code = proc.wait()
    STATE.append(f"[dashboard] process exited with code {STATE.exit_code}")
    # A pasted note belongs to the engagement's Note.txt once the run is done.
    if STATE.notes_pending and STATE.engagement:
        note_file = REPO_ROOT / STATE.engagement / "Note.txt"
        try:
            if note_file.exists():
                stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
                note_file.open("a", encoding="utf-8").write(
                    f"\n[dashboard {stamp}]\n{STATE.notes_pending.strip()}\n")
                STATE.append(f"[dashboard] notes appended to {STATE.engagement}/Note.txt")
        except OSError as exc:
            STATE.append(f"[dashboard] could not append notes: {exc}")
        STATE.notes_pending = ""


def start_process(argv: list[str], kind: str, notes: str = "") -> tuple[bool, str]:
    with STATE.lock:
        if STATE.running():
            return False, f"a {STATE.kind} run is already active -- stop it first"
        STATE.proc = None
        STATE.kind = kind
        STATE.cmd = argv
        STATE.runid = datetime.now().strftime("%Y%m%d_%H%M%S")
        STATE.engagement = None
        STATE.exit_code = None
        STATE.lines.clear()
        STATE.next_id = 1
        STATE.started_at = time.time()
        STATE.notes_pending = notes
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = LOG_DIR / f"{STATE.runid}_{kind}.log"
    log_file = log_path.open("w", encoding="utf-8", errors="replace")
    STATE.log_path = log_path
    try:
        proc = subprocess.Popen(
            argv, cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            # new session/process group so Stop can kill the whole tree
            # (the pipeline spawns many external tools)
            start_new_session=(os.name != "nt"),
        )
    except OSError as exc:
        log_file.close()
        with STATE.lock:
            STATE.kind = None
        return False, f"failed to start: {exc}"
    with STATE.lock:
        STATE.proc = proc
    STATE.append(f"[dashboard] started ({' '.join(shlex.quote(a) for a in argv)})")
    threading.Thread(target=_reader, args=(proc, log_file), daemon=True).start()
    return True, "started"


def stop_process() -> tuple[bool, str]:
    proc = STATE.proc
    if proc is None or proc.poll() is not None:
        return False, "no active run"
    try:
        if os.name != "nt" and hasattr(os, "killpg"):
            os.killpg(os.getpgid(proc.pid), signal.SIGTERM)
        else:
            proc.terminate()
        for _ in range(50):
            if proc.poll() is not None:
                break
            time.sleep(0.1)
        if proc.poll() is None:
            if os.name != "nt" and hasattr(os, "killpg"):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
            else:
                proc.kill()
        STATE.append("[dashboard] run stopped by operator")
        return True, "stopped"
    except (OSError, ProcessLookupError) as exc:
        return False, f"stop failed: {exc}"


# --------------------------------------------------------------- engagements

def list_engagements() -> list[dict]:
    out = []
    for entry in sorted(REPO_ROOT.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True):
        if not entry.is_dir() or entry.name.startswith("."):
            continue
        if (entry / "run_status.json").exists() or (entry / "subdomain").is_dir() \
                or (entry / "attack_vectors.json").exists():
            out.append({
                "name": entry.name,
                "mtime": datetime.fromtimestamp(entry.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
                "report": (entry / "report.html").exists(),
            })
    return out[:40]


def _read_lines(path: Path, cap: int = 400) -> list[str]:
    if not path.exists():
        return []
    try:
        return [ln.rstrip() for ln in path.read_text(errors="replace").splitlines()][:cap]
    except OSError:
        return []


def _json_file(path: Path):
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def engagement_summary(name: str) -> dict | None:
    root = REPO_ROOT / name
    if not root.is_dir():
        return None
    findings = _json_file(root / "attack_vectors.json") or []
    sev: dict[str, int] = {}
    for f in findings:
        sev[f.get("severity", "info")] = sev.get(f.get("severity", "info"), 0) + 1

    run_status = _json_file(root / "run_status.json") or {}
    tool_states: dict[str, int] = {}
    run_skipped: list[dict] = []
    for stage, tools in run_status.items():
        for t in tools if isinstance(tools, list) else []:
            st = t.get("state", "?")
            tool_states[st] = tool_states.get(st, 0) + 1
            if st in ("skipped", "partial", "failed") and len(run_skipped) < 60:
                run_skipped.append({"stage": stage, "tool": t.get("tool", "?"),
                                    "state": st, "reason": (t.get("reason") or "")[:140]})

    cand_dir = root / "Loot" / "vuln_candidates"
    candidates = {p.stem: len(_read_lines(p, 100000))
                  for p in sorted(cand_dir.glob("*.txt"))} if cand_dir.is_dir() else {}

    endpoints = _json_file(root / "Loot" / "api_endpoints.json") or []
    auth_counts: dict[str, int] = {}
    for e in endpoints:
        a = e.get("auth_required", "?")
        auth_counts[a] = auth_counts.get(a, 0) + 1

    shots = [f"{name}/{sub}/{p.name}"
             for sub in ("subdomain/eyewitness/screens", "nmap/eyewitness/screens")
             if (root / sub).is_dir()
             for p in sorted((root / sub).glob("*.png"))[:20]]

    def verify_summary(fname: str) -> dict | None:
        rows = _json_file(root / "Loot" / fname)
        if not isinstance(rows, list):
            return None
        confirmed = [r for r in rows if r.get("confirmed")]
        return {
            "tested": len(rows),
            "confirmed_count": len(confirmed),
            "confirmed": [{
                "url": r.get("url"), "param": r.get("param"), "method": r.get("method"),
                "evidence_name": r.get("evidence_name"),
                "evidence_payload": r.get("evidence_payload"),
                "poc_curl": r.get("poc_curl"),
                "browser_confirmed": r.get("browser_confirmed", False),
                "technique": r.get("technique"),
                "db_engine_guess": r.get("db_engine_guess"),
            } for r in confirmed[:50]],
        }

    return {
        "name": name,
        "report": (root / "report.html").exists(),
        "findings": [{
            "severity": f.get("severity", "info"), "vtype": f.get("vtype", "network"),
            "vtype_label": f.get("vtype_label", f.get("vtype", "")),
            "title": f.get("title", ""), "asset": f.get("asset", ""),
            "rationale": f.get("rationale", ""), "stage": f.get("stage", ""),
        } for f in findings],
        "sev_counts": sev,
        "tool_states": tool_states,
        "run_notes": run_skipped,
        "candidates": candidates,
        "alive_hosts": _read_lines(root / "subdomain" / "alive_domain.txt", 200),
        "framework_map": _read_lines(root / "subdomain" / "framework_map.txt", 100),
        "js_libraries": _read_lines(root / "JS" / "js_libraries.txt", 100),
        "jsleak_hits": len([ln for ln in _read_lines(root / "JS" / "jsleak.txt", 10000)
                            if ln.startswith("[+]")]),
        "api_endpoints": [{
            "url": e.get("url", ""), "method": e.get("method", ""),
            "auth_required": e.get("auth_required", "?"),
            "params": e.get("params", []),
            "status": e.get("status"),
        } for e in endpoints[:150]],
        "api_auth_counts": auth_counts,
        "screenshots": shots,
        "xss_verification": verify_summary("xss_verification.json"),
        "sqli_verification": verify_summary("sqli_verification.json"),
        "note": "\n".join(_read_lines(root / "Note.txt", 60)),
    }


# --------------------------------------------------------------- settings/config

def load_settings() -> dict:
    data = _json_file(SETTINGS_FILE)
    return data if isinstance(data, dict) else {}


def save_settings(data: dict) -> None:
    DASH_DIR.mkdir(parents=True, exist_ok=True)
    SETTINGS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def read_config() -> dict:
    if not CONFIG_FILE.exists():
        return {}
    out: dict[str, str] = {}
    for line in CONFIG_FILE.read_text(errors="replace").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, val = line.partition("=")
        out[key.strip().upper()] = val.strip()
    return out


def upsert_config(key: str, value: str) -> None:
    """Add or replace one KEY=VALUE line, preserving everything else."""
    lines = CONFIG_FILE.read_text(errors="replace").splitlines() if CONFIG_FILE.exists() else []
    key_up = key.upper()
    pattern = re.compile(r"^\s*" + re.escape(key_up) + r"\s*=")
    replaced = False
    for i, line in enumerate(lines):
        if pattern.match(line):
            lines[i] = f"{key_up}={value}"
            replaced = True
            break
    if not replaced:
        if lines and not lines[-1].strip() == "":
            lines.append("")
        lines.append(f"{key_up}={value}")
    CONFIG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def mask(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "..." + value[-2:]


# --------------------------------------------------------------- run form -> argv

def build_run_argv(form: dict) -> tuple[list[str] | None, str, str]:
    """(argv, error, notes) -- argv None on validation error."""
    target = (form.get("target") or "").strip()
    client = (form.get("client") or "").strip()
    scope = (form.get("scope") or "").strip()
    web_scope = (form.get("web_scope") or "").strip()
    out_scope = (form.get("out_of_scope") or "").strip()
    md_domain = (form.get("md_domain") or "").strip()
    notes = (form.get("notes") or "").strip()
    opts = form.get("opts") or {}

    if not target:
        return None, "target is required", notes
    if not (scope or web_scope or md_domain):
        return None, "at least one scope source is required (scope.txt box, web-scope box, or a bare -MD domain) -- the CLI refuses to run without a scope gate", notes

    runid = datetime.now().strftime("%Y%m%d_%H%M%S")
    updir = UPLOAD_DIR / runid
    argv = [sys.executable, "undertow.py", target]
    if client:
        argv += ["-C", client]
    if scope:
        updir.mkdir(parents=True, exist_ok=True)
        (updir / "scope.txt").write_text(scope + "\n", encoding="utf-8")
        argv += ["-S", str(updir / "scope.txt")]
    if web_scope:
        updir.mkdir(parents=True, exist_ok=True)
        (updir / "web_scope.txt").write_text(web_scope + "\n", encoding="utf-8")
        argv += ["-WS", str(updir / "web_scope.txt")]
    if out_scope:
        updir.mkdir(parents=True, exist_ok=True)
        (updir / "out-of-scope.txt").write_text(out_scope + "\n", encoding="utf-8")
        argv += ["-OS", str(updir / "out-of-scope.txt")]
    if md_domain:
        argv += ["-MD", md_domain]

    extra_ports = (opts.get("extra_ports") or "").strip()
    if extra_ports:
        argv += ["--extra-ports", extra_ports]
    if opts.get("timeout"):
        try:
            argv += ["--timeout", str(int(opts["timeout"]))]
        except (TypeError, ValueError):
            return None, "timeout must be an integer number of seconds", notes
    if opts.get("vuln_scan"):
        argv.append("--vuln-scan")
    if opts.get("recon_only"):
        argv.append("--recon-only")
    if opts.get("js_semgrep"):
        argv.append("--js-semgrep")
    if opts.get("shodan_use_cli"):
        argv.append("--shodan-use-cli")
    cloud_keyword = (opts.get("cloud_keyword") or "").strip()
    if cloud_keyword:
        argv += ["--cloud-keyword", cloud_keyword]
    ffuf_wl = (opts.get("ffuf_wordlist") or "").strip()
    if ffuf_wl:
        argv += ["--ffuf-wordlist", ffuf_wl]
    wl = (opts.get("wordlist") or "").strip()
    if wl:
        argv += ["--wordlist", wl]
    gh = (opts.get("github_token") or "").strip()
    if gh:
        argv += ["--github-token", gh]
    wp = (opts.get("wpscan_api_token") or "").strip()
    if wp:
        argv += ["--wpscan-api-token", wp]
    extra = (opts.get("additional_args") or "").strip()
    if extra:
        argv += shlex.split(extra)  # argv-safe: no shell involved

    return argv, "", notes


# --------------------------------------------------------------- HTTP

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UNDERTOW dashboard</title>
<style>
  :root { color-scheme: light;
    --surface-1:#fcfcfb; --page-plane:#f9f9f7; --text-primary:#0b0b0b;
    --text-secondary:#52514e; --text-muted:#898781; --gridline:#e1e0d9;
    --border:rgba(11,11,11,0.10);
    --series-1:#2a78d6; --series-2:#eb6834; --series-3:#1baf7a; --series-4:#eda100;
    --series-5:#e87ba4; --series-6:#008300; --series-7:#4a3aa7; --series-8:#e34948;
    --status-good:#0ca30c; --status-warning:#fab219; --status-serious:#ec835a;
    --status-critical:#d03b3b; --status-warning-text:#8a5c00; }
  @media (prefers-color-scheme: dark) {
    :root:where(:not([data-theme="light"])) { color-scheme: dark;
      --surface-1:#1a1a19; --page-plane:#0d0d0d; --text-primary:#ffffff;
      --text-secondary:#c3c2b7; --text-muted:#898781; --gridline:#2c2c2a;
      --border:rgba(255,255,255,0.10); --status-warning-text:var(--status-warning); } }
  * { box-sizing:border-box; } html,body { margin:0; padding:0; }
  body { background:var(--page-plane); color:var(--text-primary);
    font-family:system-ui,-apple-system,"Segoe UI",sans-serif; font-size:14px; line-height:1.5; }
  header { padding:16px 28px; background:var(--surface-1); border-bottom:1px solid var(--border);
    position:sticky; top:0; z-index:10; display:flex; justify-content:space-between; align-items:center; }
  header h1 { margin:0; font-size:17px; letter-spacing:0.04em; }
  header .meta { color:var(--text-muted); font-size:11px; }
  nav.tabs { display:flex; gap:4px; margin-top:10px; border-bottom:1px solid var(--gridline); }
  nav.tabs button { background:none; border:none; padding:9px 14px; font-size:13px; color:var(--text-secondary);
    cursor:pointer; border-bottom:2px solid transparent; font-family:inherit; }
  nav.tabs button.active { color:var(--text-primary); border-bottom-color:var(--series-1); font-weight:600; }
  main { max-width:1280px; margin:0 auto; padding:22px 28px 80px; }
  .page { display:none; } .page.active { display:block; }
  .panel { background:var(--surface-1); border:1px solid var(--border); border-radius:8px;
    padding:18px 20px; margin-bottom:18px; }
  .panel h2 { margin:0 0 12px; font-size:13px; text-transform:uppercase; letter-spacing:0.04em;
    color:var(--text-secondary); }
  .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  .grid3 { display:grid; grid-template-columns:repeat(auto-fit,minmax(240px,1fr)); gap:12px; }
  label { display:block; font-size:12px; color:var(--text-secondary); margin:10px 0 4px; }
  input[type=text], input[type=number], textarea, select { width:100%; padding:8px 10px;
    border:1px solid var(--gridline); border-radius:6px; background:var(--page-plane);
    color:var(--text-primary); font-family:inherit; font-size:13px; }
  textarea { font-family:ui-monospace,Consolas,monospace; font-size:12px; resize:vertical; }
  .checkline { display:flex; align-items:center; gap:8px; margin:8px 0; font-size:13px; color:var(--text-secondary); }
  .checkline input { width:auto; }
  .hint { font-size:11px; color:var(--text-muted); margin-top:3px; }
  .btn { font-family:inherit; font-size:13px; padding:9px 18px; border-radius:6px; border:1px solid var(--border);
    background:var(--surface-1); color:var(--text-primary); cursor:pointer; }
  .btn.primary { background:var(--series-1); color:#fff; border-color:var(--series-1); font-weight:600; }
  .btn.danger { color:var(--status-critical); border-color:var(--status-critical); }
  .btn:disabled { opacity:0.5; cursor:default; }
  .runbar { display:flex; gap:10px; align-items:center; margin-top:16px; }
  #state-chip { padding:4px 12px; border-radius:999px; font-size:12px; font-weight:700; }
  #state-chip.idle { background:var(--gridline); color:var(--text-secondary); }
  #state-chip.running { background:rgba(42,120,214,0.15); color:var(--series-1); }
  #state-chip.done { background:rgba(12,163,12,0.15); color:var(--status-good); }
  #state-chip.failed { background:rgba(208,59,59,0.15); color:var(--status-critical); }
  #log { background:#0d0d0d; color:#d8d8d2; border-radius:8px; padding:12px 14px; height:420px;
    overflow-y:auto; font-family:ui-monospace,Consolas,monospace; font-size:12px; line-height:1.45; }
  #log .l-info { color:#9ab8dd; } #log .l-ok { color:#7ed07e; } #log .l-skip { color:#e6c35c; }
  #log .l-fail { color:#ef8080; } #log .l-crit { color:#ff9d9d; font-weight:700; }
  #log .l-conf { color:#8ce99a; font-weight:700; } #log .l-dim { color:#77776f; }
  .stat-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:10px; margin-bottom:16px; }
  .stat-tile { background:var(--surface-1); border:1px solid var(--border); border-radius:8px; padding:12px 14px; }
  .stat-tile .label { color:var(--text-muted); font-size:10px; text-transform:uppercase; letter-spacing:0.03em; }
  .stat-tile .value { font-size:24px; font-weight:600; margin-top:2px; }
  .status-badge { display:inline-flex; padding:3px 9px; border-radius:4px; font-size:11px; font-weight:700;
    text-transform:uppercase; }
  .status-badge.critical { background:rgba(208,59,59,0.14); color:var(--status-critical); }
  .status-badge.high { background:rgba(236,131,90,0.16); color:var(--status-serious); }
  .status-badge.medium { background:rgba(250,178,25,0.18); color:var(--status-warning-text); }
  .status-badge.low { background:rgba(12,163,12,0.14); color:var(--status-good); }
  .status-badge.info { background:rgba(137,135,129,0.15); color:var(--text-muted); }
  .vtype-chip { display:inline-block; padding:3px 9px; border-radius:4px; font-size:11px; border:1px solid var(--border); }
  .vtype-chip.slot-1 { color:var(--series-1); border-color:var(--series-1); }
  .vtype-chip.slot-2 { color:var(--series-2); border-color:var(--series-2); }
  .vtype-chip.slot-3 { color:var(--series-3); border-color:var(--series-3); }
  .vtype-chip.slot-4 { color:var(--series-4); border-color:var(--series-4); }
  .vtype-chip.slot-5 { color:var(--series-5); border-color:var(--series-5); }
  .vtype-chip.slot-6 { color:var(--series-6); border-color:var(--series-6); }
  .vtype-chip.slot-7 { color:var(--series-7); border-color:var(--series-7); }
  .vtype-chip.slot-8 { color:var(--series-8); border-color:var(--series-8); }
  table { width:100%; border-collapse:collapse; }
  th,td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--gridline); font-size:12.5px; vertical-align:top; }
  th { color:var(--text-muted); font-size:10.5px; text-transform:uppercase; letter-spacing:0.03em; }
  td code, code { background:var(--page-plane); padding:1px 6px; border-radius:4px; font-size:11.5px; }
  .poc-block { background:var(--page-plane); border:1px solid var(--border); border-radius:6px; padding:9px 12px;
    font-size:11.5px; overflow-x:auto; white-space:pre-wrap; word-break:break-all; margin:6px 0; }
  .poc-block code { background:none; padding:0; }
  details.panel { padding:0; overflow:hidden; }
  details.panel summary { list-style:none; cursor:pointer; padding:15px 20px; display:flex;
    justify-content:space-between; user-select:none; }
  details.panel summary::-webkit-details-marker { display:none; }
  details.panel summary h2 { margin:0; }
  details.panel .panel-body { padding:0 20px 16px; }
  details.panel[open] summary .chevron { transform:rotate(90deg); }
  .chevron { color:var(--text-muted); transition:transform .15s; }
  .shot-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(200px,1fr)); gap:10px; }
  .shot-grid img { width:100%; border:1px solid var(--border); border-radius:6px; display:block; }
  .shot-host { font-size:11px; color:var(--text-muted); word-break:break-all; margin-bottom:4px; }
  .empty { color:var(--text-muted); font-style:italic; padding:8px 0; }
  .keyrow { display:flex; align-items:center; gap:12px; padding:10px 0; border-bottom:1px solid var(--gridline); }
  .keyrow .kname { font-family:ui-monospace,Consolas,monospace; font-size:13px; min-width:190px; }
  .keyrow .kdesc { font-size:12px; color:var(--text-muted); flex:1; }
  .keyrow .kval { font-family:ui-monospace,Consolas,monospace; font-size:12px; }
  .keyrow input { max-width:280px; }
  .badge-missing { color:var(--status-critical); font-size:11px; font-weight:700; }
  .badge-present { color:var(--status-good); font-size:11px; font-weight:700; }
  .scope-note { font-size:12px; color:var(--text-muted); margin-top:10px; }
  footer { padding:14px 28px; color:var(--text-muted); font-size:11px; border-top:1px solid var(--border);
    text-align:center; }
  .flexrow { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  a { color:var(--series-1); }
</style>
</head>
<body>
<header>
  <div>
    <h1>UNDERTOW — engagement dashboard</h1>
    <div class="meta">recon automation for authorized external pentest engagements ·
      this panel launches real scans at the scope you give it</div>
  </div>
  <nav class="tabs">
    <button class="tab-btn active" data-page="run">Run</button>
    <button class="tab-btn" data-page="findings">Findings</button>
    <button class="tab-btn" data-page="settings">Settings</button>
  </nav>
</header>
<main>

<section id="page-run" class="page active">
  <div class="grid2">
    <div class="panel">
      <h2>Engagement</h2>
      <label>Target (domain or IP — required)</label>
      <input type="text" id="f-target" placeholder="example.com">
      <label>Program / client name (drives the engagement folder name)</label>
      <input type="text" id="f-client" placeholder="Acme Corp">
      <label>Notes (appended to the engagement's Note.txt after the run)</label>
      <textarea id="f-notes" rows="3" placeholder="engagement context, authorization reference, who asked for this..."></textarea>
      <div class="hint">At least one scope source is required — the pipeline's Stage 3 hard gate reads exactly what you give it and never expands it.</div>
    </div>
    <div class="panel">
      <h2>Scope</h2>
      <label>scope.txt — IPs / CIDRs (one per line)</label>
      <textarea id="f-scope" rows="3" placeholder="203.0.113.0/24"></textarea>
      <label>web_scope.txt — in-scope FQDN suffixes</label>
      <textarea id="f-webscope" rows="2" placeholder="example.com"></textarea>
      <label>out-of-scope.txt — explicit exclusions (always win)</label>
      <textarea id="f-outscope" rows="2" placeholder="partner.example.com"></textarea>
      <label>…or a bare root domain (no scope files at all)</label>
      <input type="text" id="f-md" placeholder="example.com (-MD fallback)">
    </div>
  </div>

  <div class="panel">
    <h2>Run options</h2>
    <div class="grid3">
      <div>
        <label>Extra web ports (comma-separated)</label>
        <input type="text" id="o-extra-ports" placeholder="e.g. 40000,8443">
      </div>
      <div>
        <label>Per-tool timeout (seconds)</label>
        <input type="number" id="o-timeout" placeholder="180">
      </div>
      <div>
        <label>Cloud keyword (cloud_enum)</label>
        <input type="text" id="o-cloud-keyword" placeholder="defaults to client name">
      </div>
      <div>
        <label>ffuf wordlist override</label>
        <input type="text" id="o-ffuf-wordlist" placeholder="bundled wordlists/wordlist.txt">
      </div>
      <div>
        <label>DNS bruteforce wordlist (opt-in)</label>
        <input type="text" id="o-wordlist" placeholder="--wordlist">
      </div>
      <div>
        <label>Extra CLI args (argv-safe)</label>
        <input type="text" id="o-additional" placeholder="--flag value">
      </div>
    </div>
    <div class="flexrow" style="margin-top:12px">
      <span class="checkline"><input type="checkbox" id="o-vuln-scan"> opt-in nuclei/nikto vuln templates (--vuln-scan)</span>
      <span class="checkline"><input type="checkbox" id="o-recon-only"> recon only, skip Stage 9 (--recon-only)</span>
      <span class="checkline"><input type="checkbox" id="o-js-semgrep"> semgrep JS pass (--js-semgrep)</span>
      <span class="checkline"><input type="checkbox" id="o-shodan-cli"> shodan CLI (--shodan-use-cli)</span>
    </div>
    <div class="hint">API keys (GitHub / WPScan) are managed on the Settings tab and picked up from .undertow.config automatically — prefer that over pasting tokens here.</div>
  </div>

  <div class="panel">
    <div class="runbar">
      <button class="btn primary" id="btn-start">Start run</button>
      <button class="btn danger" id="btn-stop" disabled>Stop</button>
      <span id="state-chip" class="idle">idle</span>
      <span class="meta" id="run-engagement"></span>
    </div>
    <div style="margin-top:12px">
      <div id="log"><div class="l-dim">output will stream here…</div></div>
    </div>
  </div>
</section>

<section id="page-findings" class="page">
  <div class="panel">
    <div class="flexrow">
      <label style="margin:0">Engagement</label>
      <select id="e-select" style="max-width:340px"></select>
      <button class="btn" id="btn-refresh">Refresh</button>
      <button class="btn" id="btn-report" disabled>Open full report</button>
      <span style="flex:1"></span>
      <button class="btn" id="btn-verify-xss">Run verify/xss.py</button>
      <button class="btn" id="btn-verify-sqli">Run verify/sqli.py</button>
    </div>
    <div class="scope-note">verify/ buttons send live payloads at the selected engagement's in-scope hosts —
      active exploitation testing, only run it where authorization covers that. Their output streams on the Run tab.</div>
    <div id="e-body"><div class="empty">select an engagement…</div></div>
  </div>
</section>

<section id="page-settings" class="page">
  <div class="panel">
    <h2>API keys — .undertow.config</h2>
    <div id="config-list"></div>
    <div class="scope-note" id="config-path"></div>
  </div>
  <div class="panel">
    <h2>Dashboard defaults (pre-fill the Run form)</h2>
    <div class="grid3">
      <div>
        <label>Default per-tool timeout</label>
        <input type="number" id="d-timeout">
      </div>
      <div>
        <label>Default extra ports</label>
        <input type="text" id="d-extra-ports">
      </div>
      <div>
        <label>Default client name</label>
        <input type="text" id="d-client">
      </div>
    </div>
    <div class="runbar"><button class="btn primary" id="btn-save-defaults">Save defaults</button></div>
  </div>
</section>

</main>
<footer>UNDERTOW dashboard · local control surface for an authorized engagement box — never expose it beyond your testing network ·
  one pipeline or verify process at a time</footer>

<script>
"use strict";
const PREFILL = __PREFILL__;
const VTYPE_ORDER = ["secret","misconfig","takeover","outdated","tls","access","injection","network"];

// ---------- tabs
document.querySelectorAll("nav.tabs button").forEach(btn => btn.addEventListener("click", () => {
  document.querySelectorAll("nav.tabs button").forEach(b => b.classList.toggle("active", b === btn));
  document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
  document.getElementById("page-" + btn.dataset.page).classList.add("active");
  if (btn.dataset.page === "findings") loadEngagements();
  if (btn.dataset.page === "settings") loadConfig();
}));

// ---------- helpers
const $ = id => document.getElementById(id);
function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

// ---------- run form
function formJson() {
  return {
    target: $("f-target").value, client: $("f-client").value,
    scope: $("f-scope").value, web_scope: $("f-webscope").value,
    out_of_scope: $("f-outscope").value, md_domain: $("f-md").value,
    notes: $("f-notes").value,
    opts: {
      extra_ports: $("o-extra-ports").value, timeout: $("o-timeout").value,
      cloud_keyword: $("o-cloud-keyword").value, ffuf_wordlist: $("o-ffuf-wordlist").value,
      wordlist: $("o-wordlist").value, additional_args: $("o-additional").value,
      vuln_scan: $("o-vuln-scan").checked, recon_only: $("o-recon-only").checked,
      js_semgrep: $("o-js-semgrep").checked, shodan_use_cli: $("o-shodan-cli").checked,
    },
  };
}
$("btn-start").addEventListener("click", async () => {
  const r = await fetch("/api/run", {method:"POST", headers:{"Content-Type":"application/json"}, body: JSON.stringify(formJson())});
  const j = await r.json();
  if (!j.ok) alert(j.error || "could not start");
});
$("btn-stop").addEventListener("click", async () => {
  await fetch("/api/stop", {method:"POST"});
});

// ---------- live log
let lastLine = 0, wasRunning = false;
function logClass(line) {
  if (line.startsWith("[CRITICAL]") || line.startsWith("[dashboard] process exited with a nonzero")) return "l-crit";
  if (line.startsWith("[CONFIRMED") || line.includes("browser-confirmed")) return "l-conf";
  if (line.startsWith("[OK]") || line.includes("[+]")) return "l-ok";
  if (line.startsWith("[SKIP") || line.startsWith("[PARTIAL")) return "l-skip";
  if (line.startsWith("[FAIL")) return "l-fail";
  if (line.startsWith("[*]") || line.startsWith("[!]")) return "l-info";
  return "l-dim";
}
async function poll() {
  try {
    const r = await fetch("/api/log?after=" + lastLine);
    const j = await r.json();
    if (j.lines.length) {
      const log = $("log");
      if (lastLine === 0) log.textContent = "";
      for (const [id, line] of j.lines) {
        const d = el("div", logClass(line));
        d.textContent = line;
        log.appendChild(d);
      }
      log.scrollTop = log.scrollHeight;
      lastLine = j.last;
    }
    const chip = $("state-chip");
    if (j.running) { chip.className = "running"; chip.textContent = j.kind + " running…"; }
    else if (j.exit_code !== null) {
      chip.className = j.exit_code === 0 ? "done" : "failed";
      chip.textContent = j.exit_code === 0 ? "finished OK" : ("exited " + j.exit_code);
    } else { chip.className = "idle"; chip.textContent = "idle"; }
    $("btn-start").disabled = j.running; $("btn-stop").disabled = !j.running;
    $("run-engagement").textContent = j.engagement ? ("engagement: " + j.engagement) : "";
    if (wasRunning && !j.running && j.engagement) { loadEngagements(j.engagement); }
    wasRunning = j.running;
  } catch (e) { /* transient */ }
}
setInterval(poll, 1000); poll();

// ---------- findings
async function loadEngagements(select) {
  const r = await fetch("/api/engagements");
  const list = await r.json();
  const sel = $("e-select");
  sel.textContent = "";
  for (const e of list) {
    const o = el("option", "", e.name + (e.report ? "  [report]" : "  [no report]"));
    o.value = e.name;
    sel.appendChild(o);
  }
  const want = select || STATE_HINT || (list[0] && list[0].name);
  if ([...sel.options].some(o => o.value === want)) sel.value = want;
  sel.onchange = () => loadEngagement(sel.value);
  if (sel.value) loadEngagement(sel.value);
}
async function loadEngagement(name) {
  const r = await fetch("/api/engagement/" + encodeURIComponent(name));
  if (!r.ok) { $("e-body").textContent = "no such engagement"; return; }
  const d = await r.json();
  STATE_HINT = name;
  $("btn-report").disabled = !d.report;
  $("btn-report").onclick = () => window.open("/files/" + encodeURIComponent(name) + "/report.html", "_blank");

  const body = $("e-body");
  body.textContent = "";

  // stat tiles
  const sevMeta = [["critical","Critical"],["high","High"],["medium","Medium"],["low","Low"],["info","Info"]];
  const tiles = el("div", "stat-grid");
  tiles.appendChild(tileEl("Findings", d.findings.length));
  for (const [k, label] of sevMeta) tiles.appendChild(tileEl(label, d.sev_counts[k] || 0));
  tiles.appendChild(tileEl("Alive hosts", d.alive_hosts.length));
  tiles.appendChild(tileEl("API endpoints", d.api_endpoints.length));
  tiles.appendChild(tileEl("JS secrets", d.jsleak_hits));
  body.appendChild(tiles);

  // graded findings
  body.appendChild(detailsPanel("Attack vectors — " + d.findings.length + " graded finding(s)", buildFindingsTable(d)));
  // verification results
  if (d.xss_verification) body.appendChild(detailsPanel("XSS verification — " + d.xss_verification.confirmed_count + " confirmed of " + d.xss_verification.tested, buildVerifyTable(d.xss_verification.confirmed, true)));
  if (d.sqli_verification) body.appendChild(detailsPanel("SQLi verification — " + d.sqli_verification.confirmed_count + " confirmed of " + d.sqli_verification.tested, buildVerifyTable(d.sqli_verification.confirmed, false)));
  // artifacts
  body.appendChild(detailsPanel("Recon artifacts", buildArtifacts(d)));
  // screenshots
  if (d.screenshots.length) body.appendChild(detailsPanel("Screenshots (" + d.screenshots.length + ")", buildShots(d)));
  // run status notes
  if (d.run_notes.length) body.appendChild(detailsPanel("Skipped / partial / failed tools (" + d.run_notes.length + ")", buildRunNotes(d)));
}

function tileEl(label, value) {
  const t = el("div", "stat-tile");
  t.appendChild(el("div", "label", label));
  t.appendChild(el("div", "value", String(value)));
  return t;
}
function detailsPanel(title, contentNode) {
  const det = el("details", "panel");
  det.open = false;
  const sum = el("summary");
  sum.appendChild(el("h2", "", title));
  sum.appendChild(el("span", "chevron", "▶"));
  det.appendChild(sum);
  const body = el("div", "panel-body");
  body.appendChild(contentNode);
  det.appendChild(body);
  return det;
}
function buildFindingsTable(d) {
  if (!d.findings.length) return el("div", "empty", "no graded findings — run the pipeline first (or the run found nothing).");
  const wrap = el("div");
  const tbl = el("table");
  const thead = el("thead");
  const hr = el("tr");
  ["Sev", "Type", "Finding", "Asset", "Stage"].forEach(h => hr.appendChild(el("th", "", h)));
  thead.appendChild(hr); tbl.appendChild(thead);
  const tb = el("tbody");
  for (const f of d.findings) {
    const tr = el("tr");
    tr.appendChild(el("td")).appendChild(el("span", "status-badge " + f.severity, f.severity));
    const chip = el("span", "vtype-chip slot-" + (VTYPE_ORDER.indexOf(f.vtype) + 1 || 8), f.vtype_label);
    tr.appendChild(el("td")).appendChild(chip);
    tr.appendChild(el("td", "", f.title));
    tr.appendChild(el("td")).appendChild(el("code", "", f.asset));
    tr.appendChild(el("td", "", f.stage));
    tb.appendChild(tr);
  }
  tbl.appendChild(tb); wrap.appendChild(tbl);
  return wrap;
}
function buildVerifyTable(rows, isXss) {
  if (!rows.length) return el("div", "empty", "nothing confirmed");
  const wrap = el("div");
  for (const r of rows) {
    const box = el("div", "panel");
    box.style.margin = "8px 0";
    const head = el("div");
    const badge = el("span", "status-badge " + (r.browser_confirmed ? "critical" : "high"),
                     r.browser_confirmed ? "browser-confirmed" : "confirmed");
    head.appendChild(badge);
    head.appendChild(document.createTextNode(" " + r.url + " — param "));
    head.appendChild(el("code", "", r.param));
    box.appendChild(head);
    if (isXss) {
      const p = el("div", "poc-block"); p.appendChild(el("code", "", r.poc_curl || "")); box.appendChild(p);
      const pl = el("div", "poc-block"); pl.appendChild(el("code", "", r.evidence_payload || "")); box.appendChild(pl);
    } else {
      const meta = el("div", "scope-note", "technique: " + (r.technique || "?") +
        (r.db_engine_guess ? " · engine guess: " + r.db_engine_guess : ""));
      box.appendChild(meta);
      const p = el("div", "poc-block"); p.appendChild(el("code", "", r.poc_curl || "")); box.appendChild(p);
    }
    wrap.appendChild(box);
  }
  return wrap;
}
function buildArtifacts(d) {
  const wrap = el("div");
  const list = (title, lines, cls) => {
    const div = el("div");
    div.appendChild(el("h2", "", title + " (" + lines.length + ")"));
    if (!lines.length) { div.appendChild(el("div", "empty", "none")); }
    else for (const ln of lines) div.appendChild(el("div", cls || "", ln));
    return div;
  };
  // alive hosts
  wrap.appendChild(list("Alive hosts", d.alive_hosts));
  // fingerprints
  wrap.appendChild(list("Framework fingerprints", d.framework_map));
  // js libraries
  wrap.appendChild(list("JS libraries (outdated)", d.js_libraries));
  // gf candidates
  const candRows = Object.entries(d.candidates).map(([k, v]) => k + ": " + v + " candidate URL(s)");
  wrap.appendChild(list("gf candidate classes", candRows));
  // api endpoints
  const epPanel = el("div");
  epPanel.appendChild(el("h2", "", "API endpoints (" + d.api_endpoints.length + ")"));
  const counts = Object.entries(d.api_auth_counts).map(([k, v]) => "auth_required=" + k + ": " + v);
  epPanel.appendChild(el("div", "scope-note", counts.join(" · ")));
  if (d.api_endpoints.length) {
    const tbl = el("table"); const thead = el("thead"); const hr = el("tr");
    ["Auth", "Method", "URL", "Params"].forEach(h => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr); tbl.appendChild(thead);
    const tb = el("tbody");
    for (const e of d.api_endpoints) {
      const tr = el("tr");
      const bcls = e.auth_required === "yes" ? "low" : (e.auth_required === "no" ? "medium" : "info");
      tr.appendChild(el("td")).appendChild(el("span", "status-badge " + bcls, e.auth_required || "?"));
      tr.appendChild(el("td", "", e.method)); tr.appendChild(el("td")).appendChild(el("code", "", e.url));
      tr.appendChild(el("td", "", (e.params || []).join(", ")));
      tb.appendChild(tr);
    }
    tbl.appendChild(tb); epPanel.appendChild(tbl);
  }
  wrap.appendChild(epPanel);
  return wrap;
}
function buildShots(d) {
  const grid = el("div", "shot-grid");
  for (const s of d.screenshots) {
    const card = el("div");
    card.appendChild(el("div", "shot-host", s.split("/").pop()));
    const img = el("img"); img.src = "/files/" + s; img.loading = "lazy";
    card.appendChild(img);
    grid.appendChild(card);
  }
  return grid;
}
function buildRunNotes(d) {
  const wrap = el("div");
  const tbl = el("table"); const tb = el("tbody");
  for (const n of d.run_notes) {
    const tr = el("tr");
    tr.appendChild(el("td")).appendChild(el("span", "status-badge " + (n.state === "skipped" ? "info" : "medium"), n.state));
    tr.appendChild(el("td", "", n.stage));
    tr.appendChild(el("td", "", n.tool));
    tr.appendChild(el("td", "", n.reason));
    tb.appendChild(tr);
  }
  tbl.appendChild(tb); wrap.appendChild(tbl);
  return wrap;
}

$("btn-refresh").addEventListener("click", () => loadEngagements());
$("btn-verify-xss").addEventListener("click", () => startVerify("xss"));
$("btn-verify-sqli").addEventListener("click", () => startVerify("sqli"));
async function startVerify(vclass) {
  const name = $("e-select").value;
  if (!name) { alert("select an engagement first"); return; }
  if (!confirm("verify/" + vclass + ".py sends live payloads at " + name + "'s in-scope hosts.\n" +
               "Confirm this engagement's authorization covers active exploitation testing.")) return;
  const r = await fetch("/api/verify", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({vclass, engagement: name})});
  const j = await r.json();
  if (!j.ok) alert(j.error || "could not start");
  document.querySelector('nav.tabs button[data-page="run"]').click();
  lastLine = 0; $("log").textContent = "";
}

// ---------- settings
async function loadConfig() {
  const r = await fetch("/api/config");
  const j = await r.json();
  $("config-path").textContent = "config file: " + j.path;
  const box = $("config-list"); box.textContent = "";
  for (const [key, meta] of Object.entries(j.known)) {
    const row = el("div", "keyrow");
    row.appendChild(el("div", "kname", key));
    row.appendChild(el("div", "kdesc", meta.desc));
    if (meta.present) {
      row.appendChild(el("span", "kval badge-present", "present (" + meta.masked + ")"));
    } else {
      row.appendChild(el("span", "badge-missing", "MISSING"));
      const inp = el("input"); inp.type = "text"; inp.placeholder = "paste token to add"; inp.dataset.key = key;
      row.appendChild(inp);
      const btn = el("button", "btn primary", "Save");
      btn.addEventListener("click", async () => {
        if (!inp.value.trim()) { alert("value is empty"); return; }
        await fetch("/api/config", {method:"POST", headers:{"Content-Type":"application/json"},
          body: JSON.stringify({key, value: inp.value.trim()})});
        loadConfig();
      });
      row.appendChild(btn);
    }
    box.appendChild(row);
  }
  const d = j.defaults || {};
  $("d-timeout").value = d.timeout ?? "";
  $("d-extra-ports").value = d.extra_ports ?? "";
  $("d-client").value = d.client ?? "";
}
$("btn-save-defaults").addEventListener("click", async () => {
  await fetch("/api/settings", {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify({timeout: $("d-timeout").value, extra_ports: $("d-extra-ports").value, client: $("d-client").value})});
  applyDefaults();
  alert("saved");
});
function applyDefaults() {
  fetch("/api/config").then(r => r.json()).then(j => {
    const d = j.defaults || {};
    if (d.timeout && !$("o-timeout").value) $("o-timeout").value = d.timeout;
    if (d.extra_ports && !$("o-extra-ports").value) $("o-extra-ports").value = d.extra_ports;
    if (d.client && !$("f-client").value) $("f-client").value = d.client;
  });
}

// ---------- prefill (CLI args + saved defaults)
if (PREFILL.target) $("f-target").value = PREFILL.target;
if (PREFILL.client) $("f-client").value = PREFILL.client;
applyDefaults();
let STATE_HINT = null;
</script>
</body>
</html>
"""

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".json": "application/json",
    ".txt": "text/plain; charset=utf-8",
    ".xml": "text/xml; charset=utf-8",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # quiet the default stderr spam
        pass

    # ---- plumbing
    def _json(self, obj, status: int = 200) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if not length:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
            return data if isinstance(data, dict) else {}
        except (ValueError, UnicodeDecodeError):
            return {}

    def _page(self) -> None:
        prefill = json.dumps({"target": self.server.prefill_target, "client": self.server.prefill_client})
        html = PAGE.replace("__PREFILL__", prefill)
        data = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ---- GET
    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/" or path == "/index.html":
            return self._page()
        if path == "/api/log":
            after = 0
            if "?" in self.path:
                from urllib.parse import parse_qs
                after = int(parse_qs(self.path.split("?", 1)[1]).get("after", ["0"])[0] or 0)
            snap = STATE.snapshot(after)
            snap["running"] = STATE.running()
            return self._json(snap)
        if path == "/api/engagements":
            return self._json(list_engagements())
        if path.startswith("/api/engagement/"):
            name = path.rsplit("/", 1)[1]
            summary = engagement_summary(name)
            if summary is None:
                return self._json({"error": "no such engagement"}, 404)
            return self._json(summary)
        if path == "/api/config":
            cfg = read_config()
            known = {k: {"desc": d, "present": k in cfg,
                         "masked": mask(cfg.get(k, ""))} for k, d in KNOWN_KEYS.items()}
            others = {k: mask(v) for k, v in cfg.items() if k not in KNOWN_KEYS}
            return self._json({"path": str(CONFIG_FILE), "known": known, "other": others,
                               "defaults": load_settings()})
        if path.startswith("/files/"):
            return self._serve_file(path)
        return self._json({"error": "not found"}, 404)

    def _serve_file(self, path: str) -> None:
        parts = [p for p in path.split("/") if p and p not in (".", "..")][1:]  # strip "/files"
        if not parts:
            return self._json({"error": "bad path"}, 400)
        root = (REPO_ROOT / parts[0]).resolve()
        if not str(root).startswith(str(REPO_ROOT.resolve())) or not root.is_dir():
            return self._json({"error": "no such engagement"}, 404)
        target = (root / "/".join(parts[1:])).resolve() if len(parts) > 1 else root
        if not str(target).startswith(str(root)):
            return self._json({"error": "bad path"}, 400)
        if not target.is_file():
            return self._json({"error": "no such file"}, 404)
        ctype = _CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
        try:
            data = target.read_bytes()
        except OSError:
            return self._json({"error": "unreadable"}, 500)
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    # ---- POST
    def do_POST(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/api/run":
            form = self._body()
            argv, error, notes = build_run_argv(form)
            if argv is None:
                return self._json({"ok": False, "error": error}, 400)
            ok, msg = start_process(argv, "pipeline", notes)
            if ok:
                # remember the client name for the next session's prefill
                settings = load_settings()
                settings["client"] = (form.get("client") or "").strip()
                save_settings(settings)
            return self._json({"ok": ok, "error": None if ok else msg})
        if path == "/api/stop":
            ok, msg = stop_process()
            return self._json({"ok": ok, "error": None if ok else msg})
        if path == "/api/verify":
            body = self._body()
            vclass = body.get("vclass")
            engagement = body.get("engagement")
            if vclass not in ("xss", "sqli") or not engagement:
                return self._json({"ok": False, "error": "vclass must be xss|sqli and engagement required"}, 400)
            if not (REPO_ROOT / engagement).is_dir():
                return self._json({"ok": False, "error": "no such engagement"}, 404)
            ok, msg = start_process([sys.executable, f"verify/{vclass}.py", engagement], vclass)
            return self._json({"ok": ok, "error": None if ok else msg})
        if path == "/api/config":
            body = self._body()
            key = (body.get("key") or "").strip().upper()
            value = (body.get("value") or "").strip()
            if not KEY_RE.match(key) or not value:
                return self._json({"ok": False, "error": "key must look like UPPER_SNAKE_CASE and value must be non-empty"}, 400)
            try:
                upsert_config(key, value)
            except OSError as exc:
                return self._json({"ok": False, "error": str(exc)}, 500)
            return self._json({"ok": True})
        if path == "/api/settings":
            body = self._body()
            settings = load_settings()
            for k in ("timeout", "extra_ports", "client"):
                if k in body:
                    settings[k] = str(body[k]).strip()
            save_settings(settings)
            return self._json({"ok": True})
        return self._json({"error": "not found"}, 404)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, addr, prefill_target: str, prefill_client: str):
        super().__init__(addr, Handler)
        self.prefill_target = prefill_target
        self.prefill_client = prefill_client


def main() -> int:
    ap = argparse.ArgumentParser(prog="dashboard.py", description=__doc__.splitlines()[0])
    ap.add_argument("target", nargs="?", help="pre-fill the Run form's target field")
    ap.add_argument("-C", "--client-name", help="pre-fill the client/program name")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--bind", default="0.0.0.0",
                    help="listen address (default 0.0.0.0 so you can reach the panel from "
                         "another box on the engagement network; use 127.0.0.1 when browsing "
                         "from the same machine)")
    args = ap.parse_args()

    DASH_DIR.mkdir(parents=True, exist_ok=True)
    server = Server((args.bind, args.port), args.target or "", args.client_name or "")
    url = f"http://{'127.0.0.1' if args.bind == '0.0.0.0' else args.bind}:{args.port}/"
    print(f"[+] UNDERTOW dashboard listening on {args.bind}:{args.port}  ->  {url}")
    if args.bind == "0.0.0.0":
        print("[!] bound on all interfaces -- this panel launches live scans with no auth.")
        print("[!] keep it on the engagement network only, or restart with --bind 127.0.0.1.")
    print("[!] one process at a time (a pipeline run or a verify run). Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] bye")
    finally:
        if STATE.running():
            stop_process()
    return 0


if __name__ == "__main__":
    sys.exit(main())
