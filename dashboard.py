#!/usr/bin/env python3
"""UNDERTOW dashboard -- project-based web console for the recon pipeline.

    python3 dashboard.py [--port 8000] [--bind 127.0.0.1]
                         [target] [-C "Client Name"]

A thin, professional control surface over the exact same `undertow.py`
invocation the CLI runs (no separate code path) plus the `verify/` tools.
Stdlib only. Organized the way a pentest company works:

  Projects   an engagement = a project (client/program name, target,
             authorized scope, notes, lifecycle status). The CLI already
             creates one engagement folder per run day named
             `{client}_{YYYYMMDD}` and archives same-day re-runs into
             `previous/` -- the dashboard maps that existing structure
             onto the project: every matching folder is a run, every
             previous/ snapshot is an archived run. Folders matching no
             project are listed as standalone engagements and can be
             adopted into a project by client name.
  Run        launched *from a project* (scope/target pre-filled from the
             project's stored authorization), options in a modal, output
             streaming into a persistent log drawer, full process-group
             Stop, and the run's report/findings appear on the project
             page when it completes.
  Security   first launch sets an access code; every login records the
             operator name, and every action (run start/stop, verify
             start, project create/edit, config change, login success or
             failure) is appended to .dashboard/audit.log. All API and
             file routes require a signed session cookie (HttpOnly,
             SameSite=Strict, 12h expiry, HMAC-signed server-side).
             Default bind is 127.0.0.1 -- use --bind deliberately when
             the panel must be reachable from another box, because this
             panel launches live scans at client scope.

Audit note: the audit log records who did what and when, never secret
values (config values are stored, not logged; access codes are only ever
stored as salted SHA-256 hashes).
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent
DASH_DIR = REPO_ROOT / ".dashboard"
UPLOAD_DIR = DASH_DIR / "uploads"
LOG_DIR = DASH_DIR / "logs"
SETTINGS_FILE = DASH_DIR / "settings.json"
PROJECTS_FILE = DASH_DIR / "projects.json"
AUDIT_FILE = DASH_DIR / "audit.log"
SECRET_FILE = DASH_DIR / "secret.json"
CONFIG_FILE = REPO_ROOT / ".undertow.config"

# The pipeline creates engagement folders in its working directory; the
# dashboard always runs it with cwd=REPO_ROOT, so that is the engagements
# root. Mirrors modules/config.py's KNOWN_KEYS (kept local so the dashboard
# stays standalone like verify/).
KNOWN_KEYS = {
    "GITHUB_TOKEN": "Stage 1 github-subdomains passive source",
    "WPSCAN_API_TOKEN": "Stage 9 wpscan vulnerability-DB lookups (avoids rate-limiting)",
}
KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{2,40}$")
ENGAGEMENT_DIR_RE = re.compile(r"([A-Za-z0-9._ -]+_\d{8})[/\\]")
PROJECT_STATUSES = ("planning", "active", "reporting", "closed")
DASHBOARD_VERSION = "1.0"
SESSION_HOURS = 12


# --------------------------------------------------------------- auth + audit

def _load_secret() -> dict:
    """Load (or create) the dashboard's persistent secrets: the access-code
    hash and the HMAC key that signs session cookies."""
    if SECRET_FILE.exists():
        try:
            data = json.loads(SECRET_FILE.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("hmac_key"):
                return data
        except (OSError, ValueError):
            pass
    data = {
        "salt": secrets.token_hex(16),
        "code_hash": "",           # set by /api/setup on first launch
        "hmac_key": secrets.token_hex(32),
        "created": datetime.now().isoformat(timespec="seconds"),
    }
    DASH_DIR.mkdir(parents=True, exist_ok=True)
    SECRET_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return data


def access_code_set() -> bool:
    return bool(_load_secret().get("code_hash"))


def set_access_code(code: str) -> None:
    sec = _load_secret()
    sec["salt"] = secrets.token_hex(16)
    sec["code_hash"] = hashlib.sha256((sec["salt"] + code).encode("utf-8")).hexdigest()
    SECRET_FILE.write_text(json.dumps(sec, indent=2), encoding="utf-8")


def check_access_code(code: str) -> bool:
    sec = _load_secret()
    want = sec.get("code_hash") or ""
    got = hashlib.sha256((sec.get("salt", "") + code).encode("utf-8")).hexdigest()
    return bool(want) and hmac.compare_digest(want, got)


def make_session(operator: str) -> str:
    sec = _load_secret()
    payload = base64.urlsafe_b64encode(json.dumps({
        "op": operator, "exp": (datetime.now() + timedelta(hours=SESSION_HOURS)).isoformat(timespec="seconds"),
    }).encode("utf-8")).decode("ascii")
    sig = hmac.new(sec["hmac_key"].encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{payload}.{sig}"


def check_session(cookie: str | None) -> str | None:
    """Operator name if the session cookie is valid, else None."""
    if not cookie:
        return None
    for part in cookie.split(";"):
        if part.strip().startswith("utwsess="):
            token = part.strip().split("=", 1)[1]
            break
    else:
        return None
    if "." not in token:
        return None
    payload, sig = token.rsplit(".", 1)
    sec = _load_secret()
    want = hmac.new(sec["hmac_key"].encode("utf-8"), payload.encode("ascii"), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(want, sig):
        return None
    try:
        data = json.loads(base64.urlsafe_b64decode(payload.encode("ascii")))
    except (ValueError, UnicodeDecodeError):
        return None
    if datetime.fromisoformat(data["exp"]) < datetime.now():
        return None
    return str(data.get("op") or "operator")


def audit(event: str, detail: str = "") -> None:
    DASH_DIR.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with AUDIT_FILE.open("a", encoding="utf-8") as fh:
        fh.write(f"[{stamp}] {event}{(' ' + detail) if detail else ''}\n")


# --------------------------------------------------------------- run state

class RunState:
    """One active subprocess at a time: a pipeline run or a verify/ run."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.proc: subprocess.Popen | None = None
        self.kind: str | None = None          # "pipeline" | "xss" | "sqli"
        self.cmd: list[str] = []
        self.project: str | None = None        # slug, for the UI to route to
        self.engagement: str | None = None    # detected engagement folder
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
                "running": self.running(), "kind": self.kind, "cmd": self.cmd,
                "project": self.project, "engagement": self.engagement,
                "started_at": self.started_at, "exit_code": self.exit_code,
                "lines": new, "last": last,
            }


STATE = RunState()


def _reader(proc: subprocess.Popen, log_file) -> None:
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
            if m and (REPO_ROOT / m.group(1)).is_dir():
                STATE.engagement = m.group(1)
    proc.stdout.close()
    STATE.exit_code = proc.wait()
    STATE.append(f"[dashboard] process exited with code {STATE.exit_code}")
    if STATE.notes_pending and STATE.engagement:
        note_file = REPO_ROOT / STATE.engagement / "Note.txt"
        try:
            if note_file.exists():
                stamp = datetime.now().strftime("%Y-%m-%d %H:%M")
                with note_file.open("a", encoding="utf-8") as fh:
                    fh.write(f"\n[dashboard {stamp}]\n{STATE.notes_pending.strip()}\n")
                STATE.append(f"[dashboard] notes appended to {STATE.engagement}/Note.txt")
        except OSError as exc:
            STATE.append(f"[dashboard] could not append notes: {exc}")
        STATE.notes_pending = ""


def start_process(argv: list[str], kind: str, operator: str, project: str | None,
                  notes: str = "") -> tuple[bool, str]:
    with STATE.lock:
        if STATE.running():
            return False, f"a {STATE.kind} run is already active -- stop it first"
        STATE.kind = kind
        STATE.cmd = argv
        STATE.project = project
        STATE.engagement = None
        STATE.exit_code = None
        STATE.lines.clear()
        STATE.next_id = 1
        STATE.started_at = time.time()
        STATE.notes_pending = notes
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    log_path = LOG_DIR / f"{datetime.now().strftime('%Y%m%d_%H%M%S')}_{kind}.log"
    log_file = log_path.open("w", encoding="utf-8", errors="replace")
    try:
        proc = subprocess.Popen(
            argv, cwd=str(REPO_ROOT),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, encoding="utf-8", errors="replace",
            start_new_session=(os.name != "nt"),
        )
    except OSError as exc:
        log_file.close()
        with STATE.lock:
            STATE.kind = None
        return False, f"failed to start: {exc}"
    with STATE.lock:
        STATE.proc = proc
    STATE.append(f"[dashboard] started by {operator}: "
                 + " ".join(shlex.quote(a) for a in argv))
    audit("RUN-START", f"kind={kind} project={project or '-'} by={operator}")
    threading.Thread(target=_reader, args=(proc, log_file), daemon=True).start()
    return True, "started"


def stop_process(operator: str) -> tuple[bool, str]:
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
        audit("RUN-STOP", f"by={operator}")
        return True, "stopped"
    except (OSError, ProcessLookupError) as exc:
        return False, f"stop failed: {exc}"


# --------------------------------------------------------------- projects

def load_projects() -> dict:
    try:
        data = json.loads(PROJECTS_FILE.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_projects(data: dict) -> None:
    DASH_DIR.mkdir(parents=True, exist_ok=True)
    PROJECTS_FILE.write_text(json.dumps(data, indent=2), encoding="utf-8")


def project_slug(client: str) -> str:
    slug = re.sub(r"[^a-z0-9-]+", "-", client.strip().lower()).strip("-")
    return slug or "project"


def _is_engagement_dir(p: Path) -> bool:
    return p.is_dir() and not p.name.startswith(".") and (
        (p / "run_status.json").exists() or (p / "subdomain").is_dir()
        or (p / "attack_vectors.json").exists())


def _run_info(folder: Path, sub: str = "") -> dict:
    """Summary of one run: the live folder or a previous/<ts> snapshot."""
    root = folder / "previous" / sub if sub else folder
    try:
        mtime = (root / "attack_vectors.json").stat().st_mtime if (root / "attack_vectors.json").exists() \
            else root.stat().st_mtime
        when = datetime.fromtimestamp(mtime).strftime("%Y-%m-%d %H:%M")
    except OSError:
        when = ""
    av = _json_file(root / "attack_vectors.json") or []
    return {
        "folder": folder.name,
        "sub": sub,
        "when": when,
        "findings": len(av),
        "report": (root / "report.html").exists(),
        "report_path": f"{folder.name}/previous/{sub}/report.html" if sub and (root / "report.html").exists()
                       else (f"{folder.name}/report.html" if (root / "report.html").exists() else None),
        "snapshot": bool(sub),
    }


def project_runs(client: str) -> list[dict]:
    """Every run for a project: all {client}_{date} folders (newest first),
    plus each folder's previous/ snapshots as archived runs."""
    rx = re.compile(re.escape(client) + r"_\d{8}")
    folders = sorted((p for p in REPO_ROOT.iterdir() if _is_engagement_dir(p) and rx.fullmatch(p.name)),
                     key=lambda p: p.stat().st_mtime, reverse=True)
    runs: list[dict] = []
    for f in folders:
        runs.append(_run_info(f))
        prev = f / "previous"
        if prev.is_dir():
            for snap in sorted(prev.iterdir(), key=lambda p: p.stat().st_mtime, reverse=True)[:25]:
                if snap.is_dir() and any(snap.glob("attack_vectors.json")):
                    runs.append(_run_info(f, sub=snap.name))
    return runs


def projects_overview() -> dict:
    """Project cards + standalone engagement folders."""
    projects = load_projects()
    entries = []
    claimed: set[str] = set()
    for slug, meta in projects.items():
        client = meta.get("client", "")
        rx = re.compile(re.escape(client) + r"_\d{8}")
        folders = [p.name for p in REPO_ROOT.iterdir() if _is_engagement_dir(p) and rx.fullmatch(p.name)]
        claimed.update(folders)
        latest = REPO_ROOT / folders[0] if folders else None
        av = _json_file(latest / "attack_vectors.json") if latest else None
        xv = _verification_counts(latest) if latest else {}
        entries.append({
            "slug": slug, "client": client, "target": meta.get("target", ""),
            "status": meta.get("status", "planning"), "created": meta.get("created", ""),
            "runs": len(folders), "findings": len(av) if av else 0,
            "xss_confirmed": xv.get("xss"), "sqli_confirmed": xv.get("sqli"),
            "last_run": datetime.fromtimestamp(latest.stat().st_mtime).strftime("%Y-%m-%d %H:%M")
                        if latest else "",
        })
    entries.sort(key=lambda e: (e["last_run"] or e["created"]), reverse=True)
    standalone = [{
        "name": p.name, "mtime": datetime.fromtimestamp(p.stat().st_mtime).strftime("%Y-%m-%d %H:%M"),
        "findings": len(_json_file(p / "attack_vectors.json") or []),
    } for p in sorted(REPO_ROOT.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True)
        if _is_engagement_dir(p) and p.name not in claimed]
    return {"projects": entries, "standalone": standalone[:30]}


def _verification_counts(root: Path | None) -> dict:
    if not root:
        return {}
    out = {}
    for vclass in ("xss", "sqli"):
        rows = _json_file(root / "Loot" / f"{vclass}_verification.json")
        if isinstance(rows, list):
            out[vclass] = sum(1 for r in rows if r.get("confirmed"))
    return out


# --------------------------------------------------------------- engagement data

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


def engagement_summary(folder: str) -> dict | None:
    root = REPO_ROOT / folder
    if not root.is_dir():
        return None
    findings = _json_file(root / "attack_vectors.json") or []
    sev: dict[str, int] = {}
    for f in findings:
        sev[f.get("severity", "info")] = sev.get(f.get("severity", "info"), 0) + 1

    run_status = _json_file(root / "run_status.json") or {}
    tool_states: dict[str, int] = {}
    run_notes: list[dict] = []
    for stage, tools in run_status.items():
        for t in tools if isinstance(tools, list) else []:
            st = t.get("state", "?")
            tool_states[st] = tool_states.get(st, 0) + 1
            if st in ("skipped", "partial", "failed") and len(run_notes) < 60:
                run_notes.append({"stage": stage, "tool": t.get("tool", "?"),
                                  "state": st, "reason": (t.get("reason") or "")[:140]})

    cand_dir = root / "Loot" / "vuln_candidates"
    candidates = {p.stem: len(_read_lines(p, 100000))
                  for p in sorted(cand_dir.glob("*.txt"))} if cand_dir.is_dir() else {}

    endpoints = _json_file(root / "Loot" / "api_endpoints.json") or []
    auth_counts: dict[str, int] = {}
    for e in endpoints:
        a = e.get("auth_required", "?")
        auth_counts[a] = auth_counts.get(a, 0) + 1

    shots = [f"{folder}/{sub}/{p.name}"
             for sub in ("subdomain/eyewitness/screens", "nmap/eyewitness/screens")
             if (root / sub).is_dir()
             for p in sorted((root / sub).glob("*.png"))[:20]]

    def verify_rows(fname: str) -> dict | None:
        rows = _json_file(root / "Loot" / fname)
        if not isinstance(rows, list):
            return None
        confirmed = [r for r in rows if r.get("confirmed")]
        return {
            "tested": len(rows), "confirmed_count": len(confirmed),
            "confirmed": [{
                "url": r.get("url"), "param": r.get("param"), "method": r.get("method"),
                "evidence_name": r.get("evidence_name"), "evidence_payload": r.get("evidence_payload"),
                "poc_curl": r.get("poc_curl"), "browser_confirmed": r.get("browser_confirmed", False),
                "technique": r.get("technique"), "db_engine_guess": r.get("db_engine_guess"),
            } for r in confirmed[:50]],
        }

    return {
        "name": folder,
        "report": (root / "report.html").exists(),
        "findings": [{
            "severity": f.get("severity", "info"), "vtype": f.get("vtype", "network"),
            "vtype_label": f.get("vtype_label", f.get("vtype", "")),
            "title": f.get("title", ""), "asset": f.get("asset", ""),
            "rationale": f.get("rationale", ""), "stage": f.get("stage", ""),
        } for f in findings],
        "sev_counts": sev,
        "tool_states": tool_states,
        "run_notes": run_notes,
        "candidates": candidates,
        "alive_hosts": _read_lines(root / "subdomain" / "alive_domain.txt", 200),
        "framework_map": _read_lines(root / "subdomain" / "framework_map.txt", 100),
        "js_libraries": _read_lines(root / "JS" / "js_libraries.txt", 100),
        "jsleak_hits": len([ln for ln in _read_lines(root / "JS" / "jsleak.txt", 10000)
                            if ln.startswith("[+]")]),
        "api_endpoints": [{
            "url": e.get("url", ""), "method": e.get("method", ""),
            "auth_required": e.get("auth_required", "?"),
            "params": e.get("params", []), "status": e.get("status"),
        } for e in endpoints[:150]],
        "api_auth_counts": auth_counts,
        "screenshots": shots,
        "xss_verification": verify_rows("xss_verification.json"),
        "sqli_verification": verify_rows("sqli_verification.json"),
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
        lines.append(f"{key_up}={value}")
    CONFIG_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")


def mask(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "..." + value[-2:]


# --------------------------------------------------------------- project run -> argv

def build_project_argv(meta: dict, opts: dict) -> tuple[list[str] | None, str, str]:
    """argv for a project run: target/scope come from the project's stored
    authorization; only run options come from the request."""
    client = (meta.get("client") or "").strip()
    target = (meta.get("target") or "").strip()
    scope = (meta.get("scope") or "").strip()
    web_scope = (meta.get("web_scope") or "").strip()
    out_scope = (meta.get("out_of_scope") or "").strip()
    md_domain = (meta.get("md_domain") or "").strip()
    notes = (meta.get("notes") or "").strip()

    if not client:
        return None, "project has no client/program name", notes
    if not target:
        return None, "project has no target", notes
    if not (scope or web_scope or md_domain):
        return None, "project has no scope defined (scope.txt / web_scope.txt / bare domain) -- edit the project first", notes

    updir = UPLOAD_DIR / f"{project_slug(client)}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    argv = [sys.executable, "undertow.py", target, "-C", client]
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
    if cloud_keyword and cloud_keyword != client:
        argv += ["--cloud-keyword", cloud_keyword]
    ffuf_wl = (opts.get("ffuf_wordlist") or "").strip()
    if ffuf_wl:
        argv += ["--ffuf-wordlist", ffuf_wl]
    extra = (opts.get("additional_args") or "").strip()
    if extra:
        argv += shlex.split(extra)
    return argv, "", notes


# --------------------------------------------------------------- HTTP

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".png": "image/png", ".jpg": "image/jpeg",
    ".json": "application/json", ".txt": "text/plain; charset=utf-8",
    ".xml": "text/xml; charset=utf-8",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    # ---- plumbing
    def _json(self, obj, status: int = 200) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _json_auth(self, obj, status: int = 200) -> None:
        data = json.dumps(obj).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Set-Cookie", "utwsess=; Max-Age=0; Path=/; HttpOnly; SameSite=Strict")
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

    def _operator(self) -> str | None:
        return check_session(self.headers.get("Cookie"))

    # ---- GET
    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html"):
            return self._page()
        if path == "/api/bootstrap":
            return self._json({"needs_setup": not access_code_set(),
                               "logged_in": self._operator() is not None,
                               "operator": self._operator(),
                               "version": DASHBOARD_VERSION,
                               "engagements_root": str(REPO_ROOT)})
        if path == "/api/log":
            op = self._operator()
            if op is None:
                return self._json_auth({"error": "not signed in"}, 401)
            after = 0
            if "?" in self.path:
                from urllib.parse import parse_qs
                after = int((parse_qs(self.path.split("?", 1)[1]).get("after") or ["0"])[0] or 0)
            snap = STATE.snapshot(after)
            snap["running"] = STATE.running()
            return self._json(snap)
        if path == "/api/projects":
            if self._operator() is None:
                return self._json_auth({"error": "not signed in"}, 401)
            return self._json(projects_overview())
        if path.startswith("/api/projects/"):
            if self._operator() is None:
                return self._json_auth({"error": "not signed in"}, 401)
            slug = path.split("/api/projects/", 1)[1]
            projects = load_projects()
            if slug not in projects:
                return self._json({"error": "no such project"}, 404)
            meta = projects[slug]
            runs = project_runs(meta.get("client", ""))
            current = runs[0]["folder"] if runs else None
            summary = engagement_summary(current) if current else None
            return self._json({
                "slug": slug, **meta,
                "runs": runs,
                "current_folder": current,
                "summary": summary,
            })
        if path.startswith("/api/folder/"):
            if self._operator() is None:
                return self._json_auth({"error": "not signed in"}, 401)
            folder = path.split("/api/folder/", 1)[1]
            summary = engagement_summary(folder)
            if summary is None:
                return self._json({"error": "no such engagement"}, 404)
            return self._json(summary)
        if path == "/api/config":
            if self._operator() is None:
                return self._json_auth({"error": "not signed in"}, 401)
            cfg = read_config()
            known = {k: {"desc": d, "present": k in cfg,
                         "masked": mask(cfg.get(k, ""))} for k, d in KNOWN_KEYS.items()}
            return self._json({"path": str(CONFIG_FILE), "known": known, "defaults": load_settings()})
        if path.startswith("/files/"):
            if self._operator() is None:
                return self._json_auth({"error": "not signed in"}, 401)
            return self._serve_file(path)
        return self._json({"error": "not found"}, 404)

    def _serve_file(self, path: str) -> None:
        parts = [p for p in path.split("/") if p and p not in (".", "..")][1:]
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
        body = self._body()

        if path == "/api/setup":
            if access_code_set():
                return self._json({"ok": False, "error": "access code already set"}, 400)
            code = (body.get("code") or "").strip()
            if len(code) < 6:
                return self._json({"ok": False, "error": "access code must be at least 6 characters"}, 400)
            set_access_code(code)
            audit("SETUP", "access code set")
            return self._json({"ok": True})
        if path == "/api/login":
            op = (body.get("operator") or "").strip()[:60] or "operator"
            code = (body.get("code") or "").strip()
            if check_access_code(code):
                token = make_session(op)
                audit("LOGIN-OK", f"operator={op}")
                data = json.dumps({"ok": True, "operator": op}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Set-Cookie",
                                 f"utwsess={token}; Max-Age={SESSION_HOURS * 3600}; Path=/; HttpOnly; SameSite=Strict")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            audit("LOGIN-FAIL", f"operator={op}")
            return self._json({"ok": False, "error": "wrong access code"}, 403)
        if path == "/api/logout":
            op = self._operator()
            if op:
                audit("LOGOUT", f"operator={op}")
            return self._json_auth({"ok": True})

        # everything past here needs a session
        op = self._operator()
        if op is None:
            return self._json_auth({"error": "not signed in"}, 401)

        if path == "/api/change-code":
            current = (body.get("current") or "").strip()
            new = (body.get("code") or "").strip()
            if not check_access_code(current):
                audit("CODE-CHANGE-FAIL", f"by={op}")
                return self._json({"ok": False, "error": "current access code is wrong"}, 403)
            if len(new) < 6:
                return self._json({"ok": False, "error": "new access code must be at least 6 characters"}, 400)
            set_access_code(new)
            audit("CODE-CHANGE", f"by={op}")
            return self._json({"ok": True})

        if path == "/api/stop":
            ok, msg = stop_process(op)
            return self._json({"ok": ok, "error": None if ok else msg})

        if path == "/api/projects":
            client = (body.get("client") or "").strip()
            target = (body.get("target") or "").strip()
            if not client or not target:
                return self._json({"ok": False, "error": "client/program name and target are required"}, 400)
            if not ((body.get("scope") or "").strip() or (body.get("web_scope") or "").strip()
                    or (body.get("md_domain") or "").strip()):
                return self._json({"ok": False, "error": "at least one scope source is required"}, 400)
            projects = load_projects()
            slug = project_slug(client)
            if slug in projects:
                return self._json({"ok": False, "error": "a project with that name already exists"}, 400)
            projects[slug] = {
                "client": client, "target": target,
                "scope": (body.get("scope") or "").strip(),
                "web_scope": (body.get("web_scope") or "").strip(),
                "out_of_scope": (body.get("out_of_scope") or "").strip(),
                "md_domain": (body.get("md_domain") or "").strip(),
                "notes": (body.get("notes") or "").strip(),
                "status": "planning", "created": datetime.now().isoformat(timespec="minutes"),
                "created_by": op,
            }
            save_projects(projects)
            audit("PROJECT-CREATE", f"client={client} target={target} by={op}")
            return self._json({"ok": True, "slug": slug})

        if path.startswith("/api/projects/") and path.endswith("/delete"):
            slug = path.split("/api/projects/", 1)[1][: -len("/delete")]
            projects = load_projects()
            if slug not in projects:
                return self._json({"ok": False, "error": "no such project"}, 404)
            # Only the project index entry is removed -- engagement folders are
            # run data and are never deleted by the console. The folder simply
            # returns to the "standalone" list.
            del projects[slug]
            save_projects(projects)
            audit("PROJECT-DELETE", f"project={slug} by={op}")
            return self._json({"ok": True})

        if path.startswith("/api/projects/") and path.endswith("/run"):
            slug = path.split("/api/projects/", 1)[1][: -len("/run")]
            projects = load_projects()
            if slug not in projects:
                return self._json({"ok": False, "error": "no such project"}, 404)
            argv, error, notes = build_project_argv(projects[slug], body.get("opts") or {})
            if argv is None:
                return self._json({"ok": False, "error": error}, 400)
            ok, msg = start_process(argv, "pipeline", op, slug, notes)
            if ok:
                projects[slug]["status"] = "active"
                save_projects(projects)
            return self._json({"ok": ok, "error": None if ok else msg})

        if path.startswith("/api/projects/") and path.endswith("/verify"):
            slug = path.split("/api/projects/", 1)[1][: -len("/verify")]
            projects = load_projects()
            if slug not in projects:
                return self._json({"ok": False, "error": "no such project"}, 404)
            vclass = body.get("vclass")
            if vclass not in ("xss", "sqli"):
                return self._json({"ok": False, "error": "vclass must be xss or sqli"}, 400)
            runs = project_runs(projects[slug].get("client", ""))
            folder = runs[0]["folder"] if runs else None
            if not folder:
                return self._json({"ok": False, "error": "project has no completed run to verify against"}, 400)
            ok, msg = start_process([sys.executable, f"verify/{vclass}.py", folder], vclass, op, slug)
            audit("VERIFY-START", f"project={slug} vclass={vclass} folder={folder} by={op}") if ok else None
            return self._json({"ok": ok, "error": None if ok else msg})

        if path.startswith("/api/projects/"):
            slug = path.split("/api/projects/", 1)[1]
            projects = load_projects()
            if slug not in projects:
                return self._json({"ok": False, "error": "no such project"}, 404)
            meta = projects[slug]
            changed = []
            for field in ("status", "notes", "target", "scope", "web_scope", "out_of_scope", "md_domain"):
                if field in body:
                    meta[field] = str(body[field]).strip()
                    changed.append(field)
            if meta.get("status") not in PROJECT_STATUSES:
                meta["status"] = "planning"
            save_projects(projects)
            audit("PROJECT-EDIT", f"project={slug} fields={','.join(changed)} by={op}")
            return self._json({"ok": True})

        if path == "/api/config":
            key = (body.get("key") or "").strip().upper()
            value = (body.get("value") or "").strip()
            if not KEY_RE.match(key) or not value:
                return self._json({"ok": False, "error": "key must look like UPPER_SNAKE_CASE and value must be non-empty"}, 400)
            try:
                upsert_config(key, value)
            except OSError as exc:
                return self._json({"ok": False, "error": str(exc)}, 500)
            audit("CONFIG-SET", f"key={key} by={op}")
            return self._json({"ok": True})

        if path == "/api/settings":
            settings = load_settings()
            for k in ("timeout", "extra_ports", "client"):
                if k in body:
                    settings[k] = str(body[k]).strip()
            save_settings(settings)
            return self._json({"ok": True})

        return self._json({"error": "not found"}, 404)

    def _page(self) -> None:
        data = PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Server(ThreadingHTTPServer):
    daemon_threads = True


# --------------------------------------------------------------- page (single-page app)

PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UNDERTOW — engagement console</title>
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
  header { padding:14px 28px; background:var(--surface-1); border-bottom:1px solid var(--border);
    position:sticky; top:0; z-index:10; display:flex; justify-content:space-between; align-items:center; gap:14px; }
  .brand { display:flex; align-items:baseline; gap:10px; }
  .brand h1 { margin:0; font-size:17px; letter-spacing:0.06em; font-weight:700; }
  .brand .sub { color:var(--text-muted); font-size:11px; }
  header .who { color:var(--text-secondary); font-size:12px; display:flex; gap:10px; align-items:center; }
  nav.tabs { display:flex; gap:4px; border-bottom:1px solid var(--gridline); }
  nav.tabs button { background:none; border:none; padding:9px 14px; font-size:13px; color:var(--text-secondary);
    cursor:pointer; border-bottom:2px solid transparent; font-family:inherit; }
  nav.tabs button.active { color:var(--text-primary); border-bottom-color:var(--series-1); font-weight:600; }
  main { max-width:1280px; margin:0 auto; padding:22px 28px 120px; }
  .page { display:none; } .page.active { display:block; }
  .panel { background:var(--surface-1); border:1px solid var(--border); border-radius:8px;
    padding:18px 20px; margin-bottom:18px; }
  .panel h2 { margin:0 0 12px; font-size:13px; text-transform:uppercase; letter-spacing:0.04em;
    color:var(--text-secondary); }
  label { display:block; font-size:12px; color:var(--text-secondary); margin:10px 0 4px; }
  input[type=text], input[type=password], input[type=number], textarea, select { width:100%;
    padding:8px 10px; border:1px solid var(--gridline); border-radius:6px; background:var(--page-plane);
    color:var(--text-primary); font-family:inherit; font-size:13px; }
  textarea { font-family:ui-monospace,Consolas,monospace; font-size:12px; resize:vertical; }
  .btn { font-family:inherit; font-size:13px; padding:8px 16px; border-radius:6px; border:1px solid var(--border);
    background:var(--surface-1); color:var(--text-primary); cursor:pointer; }
  .btn.primary { background:var(--series-1); color:#fff; border-color:var(--series-1); font-weight:600; }
  .btn.danger { color:var(--status-critical); border-color:var(--status-critical); }
  .btn.small { padding:4px 10px; font-size:12px; }
  .btn:disabled { opacity:0.5; cursor:default; }
  .card { background:var(--surface-1); border:1px solid var(--border); border-radius:8px; padding:16px 18px; }
  .card.click { cursor:pointer; transition:border-color .1s; }
  .card.click:hover { border-color:var(--series-1); }
  .cards { display:grid; grid-template-columns:repeat(auto-fill,minmax(310px,1fr)); gap:14px; }
  .card .title { font-size:15px; font-weight:650; }
  .card .meta { color:var(--text-muted); font-size:12px; margin-top:2px; }
  .card .row { display:flex; justify-content:space-between; align-items:center; margin-top:10px; font-size:12px;
    color:var(--text-secondary); }
  .status-badge { display:inline-flex; padding:3px 9px; border-radius:4px; font-size:10.5px; font-weight:700;
    text-transform:uppercase; }
  .status-badge.critical { background:rgba(208,59,59,0.14); color:var(--status-critical); }
  .status-badge.high { background:rgba(236,131,90,0.16); color:var(--status-serious); }
  .status-badge.medium { background:rgba(250,178,25,0.18); color:var(--status-warning-text); }
  .status-badge.low { background:rgba(12,163,12,0.14); color:var(--status-good); }
  .status-badge.info { background:rgba(137,135,129,0.15); color:var(--text-muted); }
  .status-badge.neutral { background:var(--gridline); color:var(--text-secondary); }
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
  .stat-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(120px,1fr)); gap:10px; margin-bottom:16px; }
  .stat-tile { background:var(--surface-1); border:1px solid var(--border); border-radius:8px; padding:12px 14px; }
  .stat-tile .label { color:var(--text-muted); font-size:10px; text-transform:uppercase; letter-spacing:0.03em; }
  .stat-tile .value { font-size:24px; font-weight:600; margin-top:2px; }
  .empty { color:var(--text-muted); font-style:italic; padding:8px 0; }
  .scope-note { font-size:12px; color:var(--text-muted); margin-top:10px; }
  .flexrow { display:flex; gap:10px; align-items:center; flex-wrap:wrap; }
  .chip { font-family:inherit; font-size:12px; padding:5px 12px; border-radius:999px; border:1px solid var(--border);
    background:var(--surface-1); color:var(--text-secondary); cursor:pointer; }
  .chip.active { background:var(--text-primary); color:var(--surface-1); border-color:var(--text-primary); font-weight:600; }
  a { color:var(--series-1); }
  footer { padding:12px 28px; color:var(--text-muted); font-size:11px; border-top:1px solid var(--border);
    text-align:center; }
  /* log drawer */
  #drawer { position:fixed; left:0; right:0; bottom:0; background:var(--surface-1);
    border-top:1px solid var(--border); z-index:40; display:none; box-shadow:0 -6px 24px rgba(0,0,0,0.10); }
  #drawer.open { display:block; }
  #drawer .bar { display:flex; justify-content:space-between; align-items:center; padding:8px 28px; gap:10px; }
  #drawer .bar .t { font-size:12px; font-weight:700; letter-spacing:0.04em; color:var(--text-secondary);
    text-transform:uppercase; }
  #log { background:#0d0d0d; color:#d8d8d2; padding:10px 28px 14px; height:260px; overflow-y:auto;
    font-family:ui-monospace,Consolas,monospace; font-size:12px; line-height:1.45; }
  #log .l-info { color:#9ab8dd; } #log .l-ok { color:#7ed07e; } #log .l-skip { color:#e6c35c; }
  #log .l-fail { color:#ef8080; } #log .l-crit { color:#ff9d9d; font-weight:700; }
  #log .l-conf { color:#8ce99a; font-weight:700; } #log .l-dim { color:#77776f; }
  /* overlays: login / setup / modal */
  .overlay { position:fixed; inset:0; background:rgba(11,11,11,0.55); display:flex;
    align-items:center; justify-content:center; z-index:100; }
  .overlay .box { background:var(--surface-1); border:1px solid var(--border); border-radius:10px;
    padding:28px 32px; width:min(560px,92vw); max-height:88vh; overflow-y:auto; }
  .overlay .box h2 { margin:0 0 6px; font-size:16px; }
  .overlay .box .sub { color:var(--text-muted); font-size:12px; margin-bottom:14px; }
  .modal-form input, .modal-form textarea, .modal-form select { margin-bottom:4px; }
  .grid2 { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  .grid3 { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:12px; }
  .keyrow { display:flex; align-items:center; gap:12px; padding:10px 0; border-bottom:1px solid var(--gridline); }
  .keyrow .kname { font-family:ui-monospace,Consolas,monospace; font-size:13px; min-width:190px; }
  .keyrow .kdesc { font-size:12px; color:var(--text-muted); flex:1; }
  .keyrow input { max-width:240px; }
  .badge-missing { color:var(--status-critical); font-size:11px; font-weight:700; }
  .badge-present { color:var(--status-good); font-size:11px; font-weight:700; }
  #toast { position:fixed; right:22px; bottom:22px; z-index:200; display:flex; flex-direction:column; gap:8px; }
  .toast { background:var(--text-primary); color:var(--surface-1); padding:10px 16px; border-radius:8px;
    font-size:13px; box-shadow:0 6px 20px rgba(0,0,0,0.25); }
  .toast.err { background:var(--status-critical); color:#fff; }
  .projhead { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; flex-wrap:wrap; }
  .shot-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(200px,1fr)); gap:10px; }
  .shot-grid img { width:100%; border:1px solid var(--border); border-radius:6px; display:block; }
  .shot-host { font-size:11px; color:var(--text-muted); word-break:break-all; margin-bottom:4px; }
</style>
</head>
<body>

<header>
  <div class="brand">
    <h1>UNDERTOW</h1>
    <span class="sub">engagement console</span>
    <nav class="tabs">
      <button class="tab-btn active" data-page="projects">Projects</button>
      <button class="tab-btn" data-page="settings">Settings</button>
    </nav>
  </div>
  <div class="who">
    <span id="who-op"></span>
    <button class="btn small" id="btn-logout">Sign out</button>
  </div>
</header>

<main>
  <section id="page-projects" class="page active">
    <div id="projects-root"></div>
    <div id="project-detail" style="display:none"></div>
  </section>

  <section id="page-settings" class="page">
    <div class="panel">
      <h2>API keys — .undertow.config</h2>
      <div id="config-list"></div>
      <div class="scope-note" id="config-path"></div>
    </div>
    <div class="panel">
      <h2>Console defaults</h2>
      <div class="grid3">
        <div><label>Default per-tool timeout</label><input type="number" id="d-timeout"></div>
        <div><label>Default extra ports</label><input type="text" id="d-extra-ports"></div>
      </div>
      <div class="flexrow" style="margin-top:12px"><button class="btn primary" id="btn-save-defaults">Save defaults</button></div>
    </div>
    <div class="panel">
      <h2>Access code</h2>
      <div class="flexrow">
        <input type="password" id="cc-current" placeholder="current access code" style="max-width:220px">
        <input type="password" id="cc-new" placeholder="new access code (min 6 chars)" style="max-width:220px">
        <button class="btn" id="btn-change-code">Change access code</button>
      </div>
      <div class="scope-note">Changing the code does not sign out active sessions, but the next login needs the new code. The change is audit-logged.</div>
    </div>
  </section>
</main>

<div id="drawer">
  <div class="bar">
    <span class="t" id="drawer-title">Live output</span>
    <span class="flexrow">
      <span id="state-chip" class="status-badge neutral">idle</span>
      <button class="btn small danger" id="btn-stop" disabled>Stop run</button>
      <button class="btn small" id="btn-drawer-toggle">Hide</button>
    </span>
  </div>
  <div id="log"></div>
</div>

<footer>UNDERTOW · internal engagement console — authorized targets only · every action is audit-logged</footer>

<div id="overlays"></div>
<div id="toast"></div>

<script>
"use strict";
const VTYPE_ORDER = ["secret","misconfig","takeover","outdated","tls","access","injection","network"];
const $ = id => document.getElementById(id);
let OPERATOR = null, CURRENT_PROJECT = null;

function el(tag, cls, text) { const n = document.createElement(tag);
  if (cls) n.className = cls; if (text !== undefined) n.textContent = text; return n; }
function toast(msg, err) { const t = el("div", "toast" + (err ? " err" : ""), msg);
  $("toast").appendChild(t); setTimeout(() => t.remove(), 4200); }
function overlay(title, sub, buildBody) {
  const ov = el("div", "overlay"); const box = el("div", "box");
  box.appendChild(el("h2", "", title));
  if (sub) box.appendChild(el("div", "sub", sub));
  const body = el("div", "modal-form");
  buildBody(body, close);
  function close() { ov.remove(); }
  const bar = el("div"); bar.style.marginTop = "16px"; bar.style.display = "flex"; bar.style.gap = "10px";
  body.appendChild(bar);
  box.appendChild(body); ov.appendChild(box);
  ov.addEventListener("mousedown", e => { if (e.target === ov) close(); });
  $("overlays").appendChild(ov);
  return { box, close, bar };
}
async function api(path, opts) {
  const r = await fetch(path, opts ? Object.assign({headers:{"Content-Type":"application/json"}}, opts) : undefined);
  if (r.status === 401) { showLogin(); throw new Error("signed out"); }
  return r;
}

// ---------- auth flow
async function boot() {
  const r = await fetch("/api/bootstrap"); const j = await r.json();
  if (j.needs_setup) return showSetup();
  if (!j.logged_in) return showLogin();
  OPERATOR = j.operator;
  $("who-op").textContent = "operator: " + j.operator;
  loadProjects(); loadConfig(); poll();
}
function showSetup() {
  const ov = overlay("Set an access code",
    "First launch of this console. The access code gates who can start scans — pick something your team will actually remember.",
    (body, close) => {
      const i1 = el("input"); i1.type = "password"; i1.placeholder = "access code (min 6 chars)";
      const i2 = el("input"); i2.type = "password"; i2.placeholder = "repeat access code";
      body.appendChild(i1); body.appendChild(i2);
      const btn = el("button", "btn primary", "Save code");
      btn.addEventListener("click", async () => {
        if (i1.value.length < 6) return toast("code too short", true);
        if (i1.value !== i2.value) return toast("codes do not match", true);
        const r = await api("/api/setup", {method:"POST", body: JSON.stringify({code: i1.value})});
        const j = await r.json();
        if (j.ok) { close(); toast("access code saved — sign in"); showLogin(); }
        else toast(j.error, true);
      });
      body.lastChild.appendChild(btn);
    });
  return ov;
}
function showLogin() {
  OPERATOR = null;
  const ov = overlay("Sign in", "Enter your name (for the audit log) and the console access code.",
    (body, close) => {
      const iop = el("input"); iop.placeholder = "your name (recorded in the audit log)";
      const ic = el("input"); ic.type = "password"; ic.placeholder = "access code";
      body.appendChild(iop); body.appendChild(ic);
      const btn = el("button", "btn primary", "Sign in");
      btn.addEventListener("click", async () => {
        const r = await fetch("/api/login", {method:"POST", headers:{"Content-Type":"application/json"},
          body: JSON.stringify({operator: iop.value, code: ic.value})});
        const j = await r.json();
        if (j.ok) { close(); boot(); } else toast(j.error || "login failed", true);
      });
      const kb = el("button", "btn", "Cancel");
      kb.addEventListener("click", close);
      body.lastChild.appendChild(kb); body.lastChild.prepend(btn);
      iop.focus();
    });
  return ov;
}
$("btn-logout").addEventListener("click", async () => { await api("/api/logout", {method:"POST"}); showLogin(); });

// ---------- tabs
document.querySelectorAll("nav.tabs button").forEach(btn => btn.addEventListener("click", () => {
  document.querySelectorAll("nav.tabs button").forEach(b => b.classList.toggle("active", b === btn));
  document.querySelectorAll(".page").forEach(p => p.classList.remove("active"));
  $("page-" + btn.dataset.page).classList.add("active");
  if (btn.dataset.page === "projects" && CURRENT_PROJECT === null) loadProjects();
  if (btn.dataset.page === "settings") loadConfig();
}));

// ---------- live log drawer
let lastLine = 0, wasRunning = false;
function logClass(line) {
  if (line.startsWith("[CRITICAL]")) return "l-crit";
  if (line.startsWith("[CONFIRMED") || line.includes("browser-confirmed")) return "l-conf";
  if (line.startsWith("[OK]") || line.includes("[+]")) return "l-ok";
  if (line.startsWith("[SKIP") || line.startsWith("[PARTIAL")) return "l-skip";
  if (line.startsWith("[FAIL")) return "l-fail";
  if (line.startsWith("[*]") || line.startsWith("[!]") || line.startsWith("[dashboard]")) return "l-info";
  return "l-dim";
}
async function poll() {
  if (OPERATOR === null) return;
  try {
    const r = await api("/api/log?after=" + lastLine);
    const j = await r.json();
    if (j.lines.length) {
      const log = $("log");
      if (lastLine === 0 && !j.running) log.textContent = "";
      for (const [id, line] of j.lines) log.appendChild(el("div", logClass(line), line));
      log.scrollTop = log.scrollHeight;
      lastLine = j.last;
    }
    const chip = $("state-chip");
    chip.className = "status-badge " + (j.running ? "high" : (j.exit_code === 0 ? "low" : (j.exit_code === null ? "neutral" : "critical")));
    chip.textContent = j.running ? (j.kind + " running…") : (j.exit_code === null ? "idle" :
      (j.exit_code === 0 ? "finished OK" : ("exit " + j.exit_code)));
    $("btn-stop").disabled = !j.running;
    if (j.running || j.lines.length) $("drawer").classList.add("open");
    if (j.running) $("drawer-title").textContent = "Live output — " + (j.project || j.kind);
    if (wasRunning && !j.running) {
      toast(j.exit_code === 0 ? "run finished OK" : "run exited with code " + j.exit_code, j.exit_code !== 0);
      if (CURRENT_PROJECT !== null) loadProject(CURRENT_PROJECT); else loadProjects();
    }
    wasRunning = j.running;
  } catch (e) { /* transient */ }
}
setInterval(poll, 1000);
$("btn-stop").addEventListener("click", async () => {
  const r = await api("/api/stop", {method:"POST"}); const j = await r.json();
  if (!j.ok) toast(j.error, true);
});
$("btn-drawer-toggle").addEventListener("click", () => {
  const d = $("drawer");
  if (d.classList.contains("open")) d.classList.remove("open"); else d.classList.add("open");
});

// ---------- projects list
async function loadProjects() {
  const r = await api("/api/projects"); const j = await r.json();
  const root = $("projects-root"); root.textContent = "";
  $("project-detail").style.display = "none"; root.style.display = "block"; CURRENT_PROJECT = null;

  const head = el("div", "flexrow");
  head.appendChild(el("h2", "", "Projects"));
  const spacer = el("span"); spacer.style.flex = "1"; head.appendChild(spacer);
  const search = el("input"); search.type = "text"; search.placeholder = "filter…"; search.style.maxWidth = "220px";
  head.appendChild(search);
  const newBtn = el("button", "btn primary", "+ New project");
  newBtn.addEventListener("click", () => newProjectModal(null, loadProjects));
  head.appendChild(newBtn);
  root.appendChild(head);

  const cards = el("div", "cards");
  const renderCards = (filter) => {
    cards.textContent = "";
    const list = j.projects.filter(p => !filter ||
      (p.client + " " + p.target).toLowerCase().includes(filter.toLowerCase()));
    if (!list.length) cards.appendChild(el("div", "empty", "no projects match."));
    for (const p of list) {
      const c = el("div", "card click");
      const t = el("div", "title", p.client);
      c.appendChild(t);
      c.appendChild(el("div", "meta", "target: " + p.target));
      c.appendChild(el("div", "meta", (p.last_run ? "last run " + p.last_run : "never run")
        + " · " + p.runs + " run folder(s)"));
      const row = el("div", "row");
      const status = el("span", "status-badge " + statusClass(p.status), p.status);
      row.appendChild(status);
      const stats = el("span", "", p.findings + " findings" +
        (p.xss_confirmed ? " · XSS ✓" + p.xss_confirmed : "") +
        (p.sqli_confirmed ? " · SQLi ✓" + p.sqli_confirmed : ""));
      row.appendChild(stats);
      c.appendChild(row);
      c.addEventListener("click", () => loadProject(p.slug));
      cards.appendChild(c);
    }
  };
  search.addEventListener("input", () => renderCards(search.value));
  renderCards("");
  root.appendChild(cards);

  if (j.standalone.length) {
    const det = el("details", "panel");
    det.style.marginTop = "18px";
    const sum = el("summary");
    sum.appendChild(el("h2", "", "Standalone engagements (" + j.standalone.length + ")"));
    sum.appendChild(el("span", "chevron", "▶"));
    det.appendChild(sum);
    const body = el("div", "panel-body");
    const note = el("div", "scope-note",
      "Engagement folders that match no project (created without -C, or before projects existed). " +
      "Open one, or adopt it into a project named after its folder prefix.");
    body.appendChild(note);
    const tbl = el("table"); const tb = el("tbody");
    for (const s of j.standalone) {
      const tr = el("tr");
      tr.appendChild(el("td")).appendChild(el("code", "", s.name));
      tr.appendChild(el("td", "", s.mtime));
      tr.appendChild(el("td", "", s.findings + " findings"));
      const act = el("td");
      const open = el("button", "btn small", "View");
      open.addEventListener("click", () => viewStandalone(s.name));
      act.appendChild(open);
      const adopt = el("button", "btn small", "Adopt");
      adopt.addEventListener("click", () => newProjectModal(s.name.replace(/_\d{8}$/, ""), loadProjects, s.name));
      act.appendChild(adopt);
      tr.appendChild(act);
      tb.appendChild(tr);
    }
    tbl.appendChild(tb); body.appendChild(tbl); det.appendChild(body);
    root.appendChild(det);
  }
}
function statusClass(s) {
  return s === "active" ? "high" : s === "reporting" ? "medium" : s === "closed" ? "neutral" : "info";
}

// ---------- new / edit project modal
function newProjectModal(prefillClient, onDone, adoptFolder) {
  overlay("New project",
    (adoptFolder ? "Adopting existing run folder(s): " + adoptFolder + ". " : "") +
    "The client/program name is how the console groups every run — the pipeline names each run folder {client}_{date} automatically.",
    (body, close) => {
      const f = {};
      const add = (key, label, ph, ta) => {
        body.appendChild(el("label", "", label));
        const node = ta ? el("textarea") : el("input");
        if (!ta) node.type = "text";
        node.placeholder = ph || ""; if (ta) node.rows = ta;
        f[key] = node; body.appendChild(node);
      };
      add("client", "Client / program name (required)", "e.g. Northstar Freight");
      if (prefillClient) f.client.value = prefillClient;
      add("target", "Target (required)", "e.g. example.com or 203.0.113.10");
      add("scope", "Authorized scope — IPs / CIDRs, one per line", null, 3);
      add("web_scope", "In-scope FQDN suffixes", null, 2);
      add("out_of_scope", "Explicit exclusions (always win)", null, 2);
      add("md_domain", "…or a bare root domain if no scope files", "example.com");
      add("notes", "Engagement notes (authorization reference, contacts…)", null, 3);
      const btn = el("button", "btn primary", adoptFolder ? "Create & adopt" : "Create project");
      btn.addEventListener("click", async () => {
        const payload = {};
        for (const k of Object.keys(f)) payload[k] = f[k].value;
        const r = await api("/api/projects", {method:"POST", body: JSON.stringify(payload)});
        const j = await r.json();
        if (j.ok) { close(); toast("project created"); onDone && onDone(); }
        else toast(j.error, true);
      });
      body.lastChild.appendChild(btn);
      const cancel = el("button", "btn", "Cancel"); cancel.addEventListener("click", close);
      body.lastChild.appendChild(cancel);
    });
}

// ---------- project detail
async function loadProject(slug) {
  const r = await api("/api/projects/" + encodeURIComponent(slug));
  if (!r.ok) { toast("could not load project", true); return; }
  const j = await r.json();
  CURRENT_PROJECT = slug;
  const root = $("projects-root"); root.style.display = "none";
  const det = $("project-detail"); det.style.display = "block"; det.textContent = "";

  // header
  const head = el("div", "panel");
  const top = el("div", "projhead");
  const left = el("div");
  const back = el("button", "btn small", "← All projects");
  back.addEventListener("click", loadProjects);
  left.appendChild(back);
  left.appendChild(el("h2", "", j.client)).style.margin = "10px 0 2px";
  left.appendChild(el("div", "meta", "target: " + j.target + " · created " + (j.created || "?")));
  left.appendChild(el("div", "meta", (j.notes || "no notes").slice(0, 300)));
  top.appendChild(left);
  const right = el("div", "flexrow");
  const status = el("select");
  for (const s of ["planning", "active", "reporting", "closed"]) {
    const o = el("option", "", s); o.value = s; status.appendChild(o);
  }
  status.value = j.status || "planning";
  status.style.maxWidth = "140px";
  status.addEventListener("change", async () => {
    await api("/api/projects/" + encodeURIComponent(slug),
      {method:"POST", body: JSON.stringify({status: status.value})});
    toast("status: " + status.value);
  });
  right.appendChild(status);
  const runBtn = el("button", "btn primary", "Run pipeline");
  runBtn.addEventListener("click", () => runModal(j));
  right.appendChild(runBtn);
  const vx = el("button", "btn", "verify/xss.py");
  vx.addEventListener("click", () => startVerify(j, "xss"));
  const vs = el("button", "btn", "verify/sqli.py");
  vs.addEventListener("click", () => startVerify(j, "sqli"));
  right.appendChild(vx); right.appendChild(vs);
  const edit = el("button", "btn", "Edit scope");
  edit.addEventListener("click", () => editProjectModal(j, () => loadProject(slug)));
  right.appendChild(edit);
  const del = el("button", "btn danger", "Delete");
  del.title = "Removes the project entry only -- run folders are kept and return to the standalone list";
  del.addEventListener("click", () => {
    const ov = overlay("Delete project?", "This removes the project entry only. Engagement run folders are never deleted -- they return to the standalone list. The action is audit-logged.",
      (body, close) => {
        const btn = el("button", "btn danger", "Delete project");
        btn.addEventListener("click", async () => {
          const rr = await api("/api/projects/" + encodeURIComponent(slug) + "/delete", {method:"POST"});
          const oj = await rr.json();
          close();
          if (oj.ok) { toast("project deleted (run folders kept)"); loadProjects(); }
          else toast(oj.error, true);
        });
        body.lastChild.appendChild(btn);
        const cancel = el("button", "btn", "Cancel"); cancel.addEventListener("click", close);
        body.lastChild.appendChild(cancel);
      });
  });
  right.appendChild(del);
  top.appendChild(right);
  head.appendChild(top);
  head.appendChild(el("div", "scope-note",
    "verify/ sends live payloads at this project's in-scope hosts — active exploitation testing, " +
    "run only where the engagement's authorization covers it. All actions are audit-logged."));
  det.appendChild(head);

  const s = j.summary;
  // stat tiles
  if (s) {
    const tiles = el("div", "stat-grid");
    tiles.appendChild(tileEl("Findings", s.findings.length));
    for (const [k, lbl] of [["critical","Critical"],["high","High"],["medium","Medium"],["low","Low"],["info","Info"]])
      tiles.appendChild(tileEl(lbl, s.sev_counts[k] || 0));
    tiles.appendChild(tileEl("Runs", j.runs.length));
    det.appendChild(tiles);
  }

  // runs
  det.appendChild(detailsPanel("Runs — " + j.runs.length + " (newest first)", runsTable(j, s)));

  if (s) {
    // findings with filters
    det.appendChild(findingsPanel(s));
    if (s.xss_verification)
      det.appendChild(detailsPanel("XSS verification — " + s.xss_verification.confirmed_count + " confirmed of " + s.xss_verification.tested,
        buildVerifyTable(s.xss_verification.confirmed, true)));
    if (s.sqli_verification)
      det.appendChild(detailsPanel("SQLi verification — " + s.sqli_verification.confirmed_count + " confirmed of " + s.sqli_verification.tested,
        buildVerifyTable(s.sqli_verification.confirmed, false)));
    det.appendChild(detailsPanel("Recon artifacts", buildArtifacts(s)));
    if (s.screenshots.length) det.appendChild(detailsPanel("Screenshots (" + s.screenshots.length + ")", buildShots(s)));
    if (s.run_notes.length) det.appendChild(detailsPanel("Skipped / partial / failed tools (" + s.run_notes.length + ")", buildRunNotes(s)));
  } else {
    det.appendChild(el("div", "panel", "")).appendChild(el("div", "empty",
      "No runs yet — hit \"Run pipeline\" to start this project's first recon run."));
  }
}

function tileEl(label, value) {
  const t = el("div", "stat-tile");
  t.appendChild(el("div", "label", label)); t.appendChild(el("div", "value", String(value)));
  return t;
}
function detailsPanel(title, contentNode, openIt) {
  const det = el("details", "panel"); det.open = !!openIt;
  const sum = el("summary");
  sum.appendChild(el("h2", "", title)); sum.appendChild(el("span", "chevron", "▶"));
  det.appendChild(sum);
  const body = el("div", "panel-body"); body.appendChild(contentNode);
  det.appendChild(body);
  return det;
}
function runsTable(j, s) {
  const wrap = el("div");
  const tbl = el("table"); const tb = el("tbody");
  for (const run of j.runs) {
    const tr = el("tr");
    tr.appendChild(el("td", "", run.snapshot ? "archived" : "current"));
    tr.appendChild(el("td")).appendChild(el("code", "", run.sub ? run.folder + "/previous/" + run.sub : run.folder));
    tr.appendChild(el("td", "", run.when));
    tr.appendChild(el("td", "", run.findings + " findings"));
    const act = el("td");
    if (run.report && run.report_path) {
      const a = el("button", "btn small", "Report");
      a.addEventListener("click", () => window.open("/files/" + run.report_path, "_blank"));
      act.appendChild(a);
    }
    tr.appendChild(act); tb.appendChild(tr);
  }
  tbl.appendChild(tb); wrap.appendChild(tbl);
  return wrap;
}
function findingsPanel(s) {
  const panel = detailsPanel("Attack vectors — " + s.findings.length + " graded finding(s)", el("div"), true);
  const body = panel.querySelector(".panel-body");
  const bar = el("div", "flexrow"); bar.style.marginBottom = "10px";
  const active = new Set(["all"]);
  for (const [sev, lbl] of [["all","All"],["critical","Critical"],["high","High"],["medium","Medium"],["low","Low"],["info","Info"]]) {
    const chip = el("button", "chip" + (sev === "all" ? " active" : ""), lbl + " " + (sev === "all" ? s.findings.length : (s.sev_counts[sev] || 0)));
    chip.addEventListener("click", () => {
      active.clear(); active.add(sev);
      bar.querySelectorAll(".chip").forEach(c => c.classList.remove("active"));
      chip.classList.add("active");
      render();
    });
    bar.appendChild(chip);
  }
  const search = el("input"); search.type = "text"; search.placeholder = "search title/asset…";
  search.style.maxWidth = "220px";
  search.addEventListener("input", render);
  bar.appendChild(search);
  body.appendChild(bar);
  const holder = el("div"); body.appendChild(holder);
  function render() {
    holder.textContent = "";
    const q = search.value.toLowerCase();
    const rows = s.findings.filter(f => (active.has("all") || f.severity === [...active][0])
      && (!q || (f.title + " " + f.asset).toLowerCase().includes(q)));
    if (!rows.length) { holder.appendChild(el("div", "empty", "no findings match")); return; }
    const tbl = el("table"); const thead = el("thead"); const hr = el("tr");
    ["Sev","Type","Finding","Asset","Stage"].forEach(h => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr); tbl.appendChild(thead);
    const tb = el("tbody");
    for (const f of rows) {
      const tr = el("tr");
      tr.appendChild(el("td")).appendChild(el("span", "status-badge " + f.severity, f.severity));
      tr.appendChild(el("td")).appendChild(el("span",
        "vtype-chip slot-" + (VTYPE_ORDER.indexOf(f.vtype) + 1 || 8), f.vtype_label));
      tr.appendChild(el("td", "", f.title));
      tr.appendChild(el("td")).appendChild(el("code", "", f.asset));
      tr.appendChild(el("td", "", f.stage));
      tb.appendChild(tr);
    }
    tbl.appendChild(tb); holder.appendChild(tbl);
  }
  render();
  return panel;
}
function buildVerifyTable(rows, isXss) {
  if (!rows.length) return el("div", "empty", "nothing confirmed");
  const wrap = el("div");
  for (const r of rows) {
    const box = el("div", "panel"); box.style.margin = "8px 0";
    const head = el("div");
    head.appendChild(el("span", "status-badge " + (r.browser_confirmed ? "critical" : "high"),
      r.browser_confirmed ? "browser-confirmed" : "confirmed"));
    head.appendChild(document.createTextNode(" " + r.url + " — param "));
    head.appendChild(el("code", "", r.param));
    box.appendChild(head);
    if (!isXss) box.appendChild(el("div", "scope-note", "technique: " + (r.technique || "?") +
      (r.db_engine_guess ? " · engine guess: " + r.db_engine_guess : "")));
    const p = el("div", "poc-block"); p.appendChild(el("code", "", r.poc_curl || "")); box.appendChild(p);
    if (isXss) { const pl = el("div", "poc-block"); pl.appendChild(el("code", "", r.evidence_payload || "")); box.appendChild(pl); }
    wrap.appendChild(box);
  }
  return wrap;
}
function buildArtifacts(s) {
  const wrap = el("div");
  const list = (title, lines) => {
    const div = el("div");
    div.appendChild(el("h2", "", title + " (" + lines.length + ")"));
    if (!lines.length) div.appendChild(el("div", "empty", "none"));
    else for (const ln of lines) div.appendChild(el("div", "", ln));
    return div;
  };
  wrap.appendChild(list("Alive hosts", s.alive_hosts));
  wrap.appendChild(list("Framework fingerprints", s.framework_map));
  wrap.appendChild(list("JS libraries (outdated)", s.js_libraries));
  wrap.appendChild(list("gf candidate classes", Object.entries(s.candidates).map(([k, v]) => k + ": " + v)));
  const epPanel = el("div");
  epPanel.appendChild(el("h2", "", "API endpoints (" + s.api_endpoints.length + ")"));
  epPanel.appendChild(el("div", "scope-note",
    Object.entries(s.api_auth_counts).map(([k, v]) => "auth_required=" + k + ": " + v).join(" · ")));
  if (s.api_endpoints.length) {
    const tbl = el("table"); const thead = el("thead"); const hr = el("tr");
    ["Auth","Method","URL","Params"].forEach(h => hr.appendChild(el("th", "", h)));
    thead.appendChild(hr); tbl.appendChild(thead);
    const tb = el("tbody");
    for (const e of s.api_endpoints) {
      const tr = el("tr");
      tr.appendChild(el("td")).appendChild(el("span", "status-badge " +
        (e.auth_required === "yes" ? "low" : (e.auth_required === "no" ? "medium" : "info")), e.auth_required || "?"));
      tr.appendChild(el("td", "", e.method));
      tr.appendChild(el("td")).appendChild(el("code", "", e.url));
      tr.appendChild(el("td", "", (e.params || []).join(", ")));
      tb.appendChild(tr);
    }
    tbl.appendChild(tb); epPanel.appendChild(tbl);
  }
  wrap.appendChild(epPanel);
  return wrap;
}
function buildShots(s) {
  const grid = el("div", "shot-grid");
  for (const shot of s.screenshots) {
    const card = el("div");
    card.appendChild(el("div", "shot-host", shot.split("/").pop()));
    const img = el("img"); img.src = "/files/" + shot; img.loading = "lazy";
    card.appendChild(img); grid.appendChild(card);
  }
  return grid;
}
function buildRunNotes(s) {
  const wrap = el("div"); const tbl = el("table"); const tb = el("tbody");
  for (const n of s.run_notes) {
    const tr = el("tr");
    tr.appendChild(el("td")).appendChild(el("span", "status-badge " +
      (n.state === "skipped" ? "info" : "medium"), n.state));
    tr.appendChild(el("td", "", n.stage)); tr.appendChild(el("td", "", n.tool));
    tr.appendChild(el("td", "", n.reason));
    tb.appendChild(tr);
  }
  tbl.appendChild(tb); wrap.appendChild(tbl);
  return wrap;
}

// ---------- standalone folder view
async function viewStandalone(name) {
  const r = await api("/api/folder/" + encodeURIComponent(name));
  if (!r.ok) { toast("could not open", true); return; }
  const s = await r.json();
  const det = $("project-detail"); det.textContent = "";
  $("projects-root").style.display = "none"; det.style.display = "block"; CURRENT_PROJECT = null;
  const back = el("button", "btn small", "← All projects");
  back.addEventListener("click", loadProjects);
  det.appendChild(el("div", "panel")).append(back,
    el("h2", "", name), el("div", "meta", "standalone engagement (no project)"));
  const tiles = el("div", "stat-grid");
  tiles.appendChild(tileEl("Findings", s.findings.length));
  det.appendChild(tiles);
  det.appendChild(findingsPanel(s));
  if (s.screenshots.length) det.appendChild(detailsPanel("Screenshots", buildShots(s)));
  if (s.report) {
    const b = el("button", "btn primary", "Open full report");
    b.addEventListener("click", () => window.open("/files/" + name + "/report.html", "_blank"));
    det.appendChild(el("div", "panel", "")).appendChild(b);
  }
}

// ---------- run + verify launchers
function runModal(j) {
  overlay("Run pipeline — " + j.client,
    "Scope and target come from the project (" + j.target + "). Only run options are set here.",
    (body, close) => {
      const f = {};
      const add = (key, label, ph, type) => {
        body.appendChild(el("label", "", label));
        const node = el("input"); node.type = type || "text"; node.placeholder = ph || "";
        f[key] = node; body.appendChild(node);
      };
      add("extra_ports", "Extra web ports (comma-separated)", "e.g. 40000,8443");
      add("timeout", "Per-tool timeout (seconds)", "180", "number");
      add("cloud_keyword", "Cloud keyword (defaults to client name)", "");
      add("ffuf_wordlist", "ffuf wordlist override", "");
      add("additional_args", "Extra CLI args (argv-safe)", "--flag value");
      const mk = (key, label) => {
        const line = el("div", "flexrow");
        const cb = el("input"); cb.type = "checkbox";
        const lb = el("span", "", label); lb.style.fontSize = "13px";
        cb.style.width = "auto"; line.appendChild(cb); line.appendChild(lb);
        f[key] = cb; body.appendChild(line);
      };
      mk("vuln_scan", "opt-in nuclei/nikto vuln templates (--vuln-scan)");
      mk("recon_only", "recon only, skip Stage 9 (--recon-only)");
      mk("js_semgrep", "semgrep JS pass (--js-semgrep)");
      mk("shodan_use_cli", "shodan CLI (--shodan-use-cli)");
      const btn = el("button", "btn primary", "Start run");
      btn.addEventListener("click", async () => {
        const opts = {timeout: f.timeout.value, extra_ports: f.extra_ports.value,
          cloud_keyword: f.cloud_keyword.value, ffuf_wordlist: f.ffuf_wordlist.value,
          additional_args: f.additional_args.value, vuln_scan: f.vuln_scan.checked,
          recon_only: f.recon_only.checked, js_semgrep: f.js_semgrep.checked,
          shodan_use_cli: f.shodan_use_cli.checked};
        const r = await api("/api/projects/" + encodeURIComponent(j.slug) + "/run",
          {method:"POST", body: JSON.stringify({opts})});
        const out = await r.json();
        if (out.ok) { close(); toast("run started"); lastLine = 0; $("log").textContent = "";
          $("drawer").classList.add("open"); }
        else toast(out.error, true);
      });
      body.lastChild.appendChild(btn);
      const cancel = el("button", "btn", "Cancel"); cancel.addEventListener("click", close);
      body.lastChild.appendChild(cancel);
    });
}
async function startVerify(j, vclass) {
  const ok = await new Promise(res => {
    const ov = overlay("Confirm — verify/" + vclass + ".py",
      "This sends live exploitation payloads at " + j.client + "'s in-scope hosts. Only continue if the engagement's authorization covers active testing. The action is audit-logged.",
      (body, close) => {
        const btn = el("button", "btn danger", "I'm authorized — run it");
        btn.addEventListener("click", () => { close(); res(true); });
        body.lastChild.appendChild(btn);
        const cancel = el("button", "btn", "Cancel"); cancel.addEventListener("click", () => { close(); res(false); });
        body.lastChild.appendChild(cancel);
      });
  });
  if (!ok) return;
  const r = await api("/api/projects/" + encodeURIComponent(j.slug) + "/verify",
    {method:"POST", body: JSON.stringify({vclass})});
  const out = await r.json();
  if (out.ok) { toast(vclass + " verification started"); lastLine = 0; $("log").textContent = "";
    $("drawer").classList.add("open"); }
  else toast(out.error, true);
}

// ---------- settings
async function loadConfig() {
  const r = await api("/api/config"); const j = await r.json();
  $("config-path").textContent = "config file: " + j.path;
  const box = $("config-list"); box.textContent = "";
  for (const [key, meta] of Object.entries(j.known)) {
    const row = el("div", "keyrow");
    row.appendChild(el("div", "kname", key));
    row.appendChild(el("div", "kdesc", meta.desc));
    if (meta.present) row.appendChild(el("span", "kval badge-present", "present (" + meta.masked + ")"));
    else {
      row.appendChild(el("span", "badge-missing", "MISSING"));
      const inp = el("input"); inp.type = "password"; inp.placeholder = "paste token to add";
      row.appendChild(inp);
      const btn = el("button", "btn small primary", "Save");
      btn.addEventListener("click", async () => {
        if (!inp.value.trim()) return toast("value is empty", true);
        const rr = await api("/api/config", {method:"POST", body: JSON.stringify({key, value: inp.value.trim()})});
        const oj = await rr.json();
        if (oj.ok) { toast(key + " saved"); loadConfig(); } else toast(oj.error, true);
      });
      row.appendChild(btn);
    }
    box.appendChild(row);
  }
  const d = j.defaults || {};
  $("d-timeout").value = d.timeout ?? "";
  $("d-extra-ports").value = d.extra_ports ?? "";
}
$("btn-save-defaults").addEventListener("click", async () => {
  await api("/api/settings", {method:"POST",
    body: JSON.stringify({timeout: $("d-timeout").value, extra_ports: $("d-extra-ports").value})});
  toast("saved");
});
$("btn-change-code").addEventListener("click", async () => {
  if (!$("cc-current").value || $("cc-new").value.length < 6) return toast("fill both fields (new code min 6 chars)", true);
  const r = await api("/api/change-code", {method:"POST",
    body: JSON.stringify({current: $("cc-current").value, code: $("cc-new").value})});
  const j = await r.json();
  if (j.ok) { toast("access code changed"); $("cc-current").value = ""; $("cc-new").value = ""; }
  else toast(j.error, true);
});

boot();
</script>
</body>
</html>
"""


def main() -> int:
    ap = argparse.ArgumentParser(prog="dashboard.py", description=__doc__.splitlines()[0])
    ap.add_argument("target", nargs="?", help=argparse.SUPPRESS)   # accepted for parity; projects own the target now
    ap.add_argument("-C", "--client-name", help=argparse.SUPPRESS)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--bind", default="127.0.0.1",
                    help="listen address (default 127.0.0.1 — this panel launches live "
                         "scans; bind it to the engagement network only when you must)")
    args = ap.parse_args()

    DASH_DIR.mkdir(parents=True, exist_ok=True)
    _load_secret()
    server = Server((args.bind, args.port), Handler)
    url = f"http://{args.bind if args.bind != '0.0.0.0' else '127.0.0.1'}:{args.port}/"
    print(f"[+] UNDERTOW engagement console v{DASHBOARD_VERSION} on {args.bind}:{args.port}  ->  {url}")
    if args.bind not in ("127.0.0.1", "localhost", "::1"):
        print("[!] listening beyond loopback: this panel launches live scans and serves")
        print("[!] engagement data after an access-code login. Keep it on the engagement network only.")
    print("[!] one process at a time (a pipeline run or a verify run). Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[*] bye")
    finally:
        if STATE.running():
            stop_process("shutdown")
    return 0


if __name__ == "__main__":
    sys.exit(main())
