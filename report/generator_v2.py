"""Stage 11 — Report Generation for UNDERTOW.

Renders the tabbed design (Dashboard / Attack Vectors / Leaked & Sensitive
Data / Recon Detail) as a single
self-contained HTML file — no server, no external CDN, must open standalone
for client delivery. Consumes Stage 10's attack_vectors.json as the Attack
Vectors tab's primary data source (absolute rule 7: that ranking, not raw
counts, is the report's primary view).

Known, deliberate omission: DNS-records and WHOIS panels are *not* rendered.
No pipeline stage produces that data, so this generator doesn't fabricate
empty panels for it. Flagged, not silently dropped.
"""
from __future__ import annotations

import base64
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin

from jinja2 import Environment, FileSystemLoader

from modules import jsleak_parse, knowledge, runner, wpscan_parse
from modules.grading import VTYPE_LABELS

TEMPLATE_DIR = Path(__file__).parent / "templates"
VTYPE_SLOT = {k: i + 1 for i, k in enumerate(VTYPE_LABELS)}

# A finding counts as "leaked & sensitive data" if it's a credential/secret or
# a publicly-readable data store — broader than the vtype=="secret" filter
# chip alone (the workflow spec explicitly lists exposed .git and public
# cloud buckets on this tab too, even though their Attack-Vector vtype is
# "misconfig" for chip-filtering purposes).
LEAK_TITLE_MARKERS = (".git directory exposed", "Publicly listable cloud storage bucket")


def _is_leak(finding: dict) -> bool:
    return finding["vtype"] == "secret" or finding["title"] in LEAK_TITLE_MARKERS


# --------------------------------------------------------------- dashboard

def _load_findings(engagement_root: Path) -> list[dict]:
    f = engagement_root / "attack_vectors.json"
    if not f.exists():
        return []
    data = json.loads(f.read_text())
    for d in data:
        d["slot"] = VTYPE_SLOT.get(d["vtype"], 8)
    return data


def _severity_bars(findings: list[dict]) -> list[dict]:
    order = [("critical", "Critical"), ("high", "High"), ("medium", "Medium"), ("low", "Low"), ("info", "Info")]
    counts = {k: 0 for k, _ in order}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    max_count = max(counts.values(), default=0) or 1
    return [{"key": k, "label": label, "count": counts[k], "pct": round(counts[k] / max_count * 100)} for k, label in order]


def _vtype_bars(findings: list[dict]) -> list[dict]:
    counts = {k: 0 for k in VTYPE_LABELS}
    for f in findings:
        counts[f["vtype"]] = counts.get(f["vtype"], 0) + 1
    max_count = max(counts.values(), default=0) or 1
    return [
        {"slot": VTYPE_SLOT[k], "key": k, "label": label, "count": counts[k], "pct": round(counts[k] / max_count * 100)}
        for k, label in VTYPE_LABELS.items()
    ]


def _stats(engagement_root: Path, findings: list[dict]) -> dict:
    sub = engagement_root / "subdomain"
    return {
        "total_findings": len(findings),
        "subdomains": runner.count_lines(sub / "all_domain.txt"),
        "alive": runner.count_lines(sub / "alive_domain.txt"),
        "inscope": runner.count_lines(sub / "INSCOPE_domain.txt"),
        "dropped": max(runner.count_lines(sub / "OUT_OF_SCOPE_domain.txt") - 1, 0),  # minus header comment line
    }


def _run_status(root: Path) -> list[dict] | None:
    """Skipped/failed/partial tools; None if the run recorded no status."""
    try:
        status = json.loads((root / "run_status.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return [{"stage": stage.split(" \u2014 ")[0], **row} for stage, rows in status.items() for row in rows]


# --------------------------------------------------------- recon detail tab

ALIVE_LINE_RE = re.compile(r"^(?P<host>\S+)\s+\[(?P<status>[^\]]*)\]\s+\[(?P<title>.*)\]\s+\[(?P<ip>[^\]]*)\]$")


def _scope_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "subdomain" / "INSCOPE_subdomain_ip.txt"):
        if " -> " in line:
            host, ip = line.split(" -> ", 1)
            rows.append({"host": host, "ip": ip, "status": "In-scope", "reason": "matched scope.txt/web_scope.txt"})
    for line in runner.read_lines(root / "subdomain" / "OUT_OF_SCOPE_domain.txt"):
        m = re.match(r"^(\S+) -> (\S+)\s+\((.+)\)$", line)
        if m:
            rows.append({"host": m.group(1), "ip": m.group(2), "status": "Dropped", "reason": m.group(3)})
    return rows


def _alive_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "subdomain" / "alive_domain.txt"):
        m = ALIVE_LINE_RE.match(line)
        if m:
            rows.append(m.groupdict())
    return rows


def _port_hosts(root: Path) -> list[dict]:
    xml_path = root / "nmap" / ".nmap_raw.xml"
    if not xml_path.exists():
        return []
    try:
        xml_root = ET.fromstring(xml_path.read_text())
    except ET.ParseError:
        return []
    hosts = []
    for host_el in xml_root.findall("host"):
        addr_el = host_el.find("address")
        if addr_el is None:
            continue
        ports = []
        for port_el in host_el.findall(".//port"):
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            service_el = port_el.find("service")
            ports.append({
                "port": port_el.get("portid", ""), "protocol": port_el.get("protocol", ""),
                "service": service_el.get("name", "") if service_el is not None else "",
                "product": service_el.get("product", "") if service_el is not None else "",
                "version": service_el.get("version", "") if service_el is not None else "",
            })
        if ports:
            hosts.append({"ip": addr_el.get("addr", ""), "ports": ports})
    return hosts


JS_LINK_KEYWORDS = {"admin", "actuator", "internal", "debug", "config", "backup", "secret", "reset-password"}


def _js_endpoints(root: Path) -> list[dict]:
    rows = {}
    for link, js_url in jsleak_parse.links(runner.read_lines(root / "JS" / "jsleak.txt")):
        try:
            endpoint = urljoin(js_url, link)
        except ValueError:
            endpoint = link
        hits = sorted(kw for kw in JS_LINK_KEYWORDS if kw in link.lower())
        rows[endpoint] = {
            "endpoint": endpoint,
            "reason": f"Path contains '{hits[0]}'" if hits else "Discovered via jsleak linkFinder",
            "severity": "high" if hits else "low",
        }
    return sorted(rows.values(), key=lambda row: (row["severity"] != "high", row["endpoint"]))


VULN_CANDIDATE_CLASSES = [
    ("sqli", "SQLi"), ("xss", "XSS"), ("lfi", "LFI"), ("redirect", "Open Redirect"),
    ("idor", "IDOR"), ("debug_logic", "Debug/Logic exposure"), ("ssrf", "SSRF"),
    ("rce", "RCE"), ("ssti", "SSTI"),
]


def _vuln_candidates(root: Path) -> list[dict]:
    vdir = root / "Loot" / "vuln_candidates"
    if not vdir.exists():
        return []
    rows = []
    for fname, label in VULN_CANDIDATE_CLASSES:
        f = vdir / f"{fname}.txt"
        lines = runner.read_lines(f)
        example = lines[0] if lines else "— none flagged this engagement —"
        rows.append({"cls": label, "example": example, "file": f"Loot/vuln_candidates/{fname}.txt"})
    return rows


# SSTI engine-confirmation matrix relocated to modules/knowledge.py; the
# assignment keeps this module's internal name.
_SSTI_ENGINE_HINTS = knowledge.SSTI_ENGINE_HINTS


def _ssti_hint(root: Path) -> str:
    engines = []
    for line in runner.read_lines(root / "subdomain" / "framework_map.txt"):
        if " -> " not in line:
            continue
        fp = line.partition(" -> ")[2].lower()
        for marker, engine in _SSTI_ENGINE_HINTS:
            if marker in fp and engine not in engines:
                engines.append(engine)
    hint = ("Universal detection polyglot: ${{<%[%'\"}}%\\ — distinctive errors per engine. "
            "Confirm before assuming RCE: {{7*7}}=49 → Jinja2/Twig/Nunjucks (Jinja2 only: {{7*'7'}}=7777777; "
            "Twig: 49); ${7*7}=49 → FreeMarker/Velocity/Thymeleaf/SpEL; <%= 7*7 %> → ERB/EJS; "
            "#{7*7}=49 → Pug/Slim; @(7*7)=49 → Razor (runtime-compile only).")
    if engines:
        hint += " Engines fingerprinted this engagement: " + ", ".join(engines) + "."
    return hint



def _wpscan_rows(root: Path) -> list[dict]:
    rows = []
    wpdir = root / "wpscan"
    if not wpdir.exists():
        return rows
    for f in sorted(wpdir.glob("*.txt")):
        for item in wpscan_parse.parse(runner.read_lines(f)).items:
            name = item.name if item.kind == "core" else f"{item.name} ({item.kind})"
            notes = list(item.vulns)
            if item.status in ("Insecure", "Outdated"):
                notes.append(f"{item.status} core version")
            elif item.latest and not notes:
                notes.append(f"Outdated, latest is {item.latest}")
            rows.extend({"plugin": f"{name} on {f.stem}", "version": item.version, "vulnerable_to": n} for n in notes)
    return rows


def _ssl_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "MISC" / "sslscan.txt"):
        if line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) >= 3:
            rows.append({"asset": parts[0], "tls10": parts[1], "tls11": parts[2]})
    return rows


def _ike_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "MISC" / "ike-scan.txt"):
        if line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) >= 2:
            rows.append({"asset": parts[0], "hash_found": parts[1], "detail": parts[2] if len(parts) > 2 else ""})
    return rows


def _subzy_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "MISC" / "subzy.txt"):
        if line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) >= 2:
            rows.append({"subdomain": parts[0], "likelihood": parts[1], "detail": parts[2] if len(parts) > 2 else ""})
    return rows


def _social_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "MISC" / "socialhunter.txt"):
        if line.startswith("#"):
            continue
        parts = line.split(None, 1)
        if parts:
            rows.append({"asset": parts[0], "link": parts[1] if len(parts) > 1 else ""})
    return rows


def _clickjack_rows(root: Path) -> list[dict]:
    f = root / "MISC" / "clickjack_poc.html"
    if not f.exists():
        return []
    rows = []
    for m in re.finditer(r"<!-- (\S+): Vulnerable=(Yes|No) \((.+?)\) -->", f.read_text(errors="replace")):
        rows.append({"asset": m.group(1), "vulnerable": m.group(2), "detail": m.group(3)})
    return rows


def _sshgit_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "MISC" / "ssh-audit.txt"):
        if " -> " in line:
            target, result = line.split(" -> ", 1)
            rows.append({"tool": "ssh-audit", "target": target, "result": result, "raw_file": "MISC/ssh-audit.txt"})
    for line in runner.read_lines(root / "MISC" / "git_exposure.txt"):
        if " -> " in line:
            target, result = line.split(" -> ", 1)
            rows.append({"tool": "git exposure check", "target": target, "result": result, "raw_file": "MISC/git_exposure.txt"})
    return rows


def _deser_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "MISC" / "deser_cookies.txt"):
        if " -> " in line:
            cookie, result = line.split(" -> ", 1)
            rows.append({"tool": "Deserialization/JWT cookie fingerprint", "target": cookie, "result": result, "raw_file": "MISC/deser_cookies.txt"})
    return rows


def _not_run(root: Path, vuln_scan: bool) -> list[dict]:
    if vuln_scan:
        return []
    return [
        {"tool": "nuclei", "note": "opt-in, not run this engagement (--vuln-scan not set)"},
        {"tool": "nikto", "note": "opt-in, not run this engagement (--vuln-scan not set)"},
    ]


def _cloud_rows(root: Path) -> list[dict]:
    rows = []
    for line in runner.read_lines(root / "MISC" / "cloud_assets.txt"):
        parts = [p.strip() for p in line.split("|")]
        if len(parts) == 3:
            rows.append({"provider": parts[0], "resource": parts[1], "status": parts[2]})
    return rows


def _cloud_status(root: Path) -> str:
    """Definitive Stage 8 verdict for the report — 'not run' vs 'ran clean'.

    cloud_assets.py always writes MISC/cloud_assets.txt when cloud_enum
    completes, even with zero hits, so the file's existence is the ran/not-ran
    discriminator. A timeout/error path bails before the MISC file is written
    but after save_raw() — so RAW/cloud_assets.txt existing without the MISC
    file means the stage ran and failed to finish. Anything else is 'not run'
    (no --cloud-keyword given, cloud_enum not installed, or the stage absent
    from an older engagement run).
    """
    if (root / "MISC" / "cloud_assets.txt").exists():
        return "clean"
    if (root / "RAW" / "cloud_assets.txt").exists():
        return "partial"
    return "not_run"


def _xss_verification(root: Path) -> dict:
    """verify/xss.py's output, if a human ran it against this engagement.
    Not part of the default pipeline -- see CLAUDE.md's verify/ section --
    so 'not_run' here just means that separate, opt-in tool was never
    pointed at this folder, not that anything failed."""
    # verify/xss.py writes under Loot/verification/xss/; the Loot/ root
    # path is the legacy location from before verification output moved
    # into per-class folders.
    f = root / "Loot" / "verification" / "xss" / "xss_verification.json"
    if not f.exists():
        f = root / "Loot" / "xss_verification.json"
    if not f.exists():
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}

    confirmed = []
    for r in rows:
        if not r.get("confirmed"):
            continue
        shot_path = root / r["screenshot"] if r.get("screenshot") else None
        data_uri = ""
        if shot_path and shot_path.exists():
            try:
                data_uri = "data:image/png;base64," + base64.b64encode(shot_path.read_bytes()).decode("ascii")
            except OSError:
                data_uri = ""
        confirmed.append({**r, "screenshot_data_uri": data_uri})

    review = [r for r in rows if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _sqli_verification(root: Path) -> dict:
    """verify/sqli.py's output, if a human ran it against this engagement.
    Mirrors _xss_verification()'s definitive status pattern. There is no
    DOM/execution to watch fire (confirmation rests on the tool's own
    reproduce / three-way / repeat discipline, not a browser), but a GET
    finding does get a plain evidentiary screenshot of the PoC request's
    response (common.browser_screenshot() in sqli.py) -- embedded the same
    way xss.py's execution screenshots are."""
    # verify/sqli.py writes under Loot/verification/sqli/; the Loot/ root
    # path is the legacy location.
    f = root / "Loot" / "verification" / "sqli" / "sqli_verification.json"
    if not f.exists():
        f = root / "Loot" / "sqli_verification.json"
    if not f.exists():
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}

    confirmed = []
    for r in rows:
        if not r.get("confirmed"):
            continue
        shot_path = root / r["screenshot"] if r.get("screenshot") else None
        data_uri = ""
        if shot_path and shot_path.exists():
            try:
                data_uri = "data:image/png;base64," + base64.b64encode(shot_path.read_bytes()).decode("ascii")
            except OSError:
                data_uri = ""
        confirmed.append({**r, "screenshot_data_uri": data_uri})

    review = [r for r in rows
              if not r.get("confirmed")
              and r.get("verdict") in ("needs_manual_review", "anomalous_no_signature")]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _lfi_verification(root: Path) -> dict:
    """verify/lfi.py's output -- same loader shape as _sqli_verification()."""
    for f in (root / "Loot" / "verification" / "lfi" / "lfi_verification.json",
              root / "Loot" / "lfi_verification.json"):
        if f.exists():
            break
    else:
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    confirmed = []
    for r in rows:
        if not r.get("confirmed"):
            continue
        shot_path = root / r["screenshot"] if r.get("screenshot") else None
        data_uri = ""
        if shot_path and shot_path.exists():
            try:
                data_uri = "data:image/png;base64," + base64.b64encode(shot_path.read_bytes()).decode("ascii")
            except OSError:
                data_uri = ""
        confirmed.append({**r, "screenshot_data_uri": data_uri})
    review = [r for r in rows
              if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _ssrf_verification(root: Path) -> dict:
    """verify/ssrf.py's output -- same loader shape as _sqli_verification()."""
    for f in (root / "Loot" / "verification" / "ssrf" / "ssrf_verification.json",
              root / "Loot" / "ssrf_verification.json"):
        if f.exists():
            break
    else:
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    confirmed = []
    for r in rows:
        if not r.get("confirmed"):
            continue
        shot_path = root / r["screenshot"] if r.get("screenshot") else None
        data_uri = ""
        if shot_path and shot_path.exists():
            try:
                data_uri = "data:image/png;base64," + base64.b64encode(shot_path.read_bytes()).decode("ascii")
            except OSError:
                data_uri = ""
        confirmed.append({**r, "screenshot_data_uri": data_uri})
    review = [r for r in rows
              if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _ssti_verification(root: Path) -> dict:
    """verify/ssti.py's output -- same loader shape as _sqli_verification()."""
    for f in (root / "Loot" / "verification" / "ssti" / "ssti_verification.json",
              root / "Loot" / "ssti_verification.json"):
        if f.exists():
            break
    else:
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    confirmed = []
    for r in rows:
        if not r.get("confirmed"):
            continue
        shot_path = root / r["screenshot"] if r.get("screenshot") else None
        data_uri = ""
        if shot_path and shot_path.exists():
            try:
                data_uri = "data:image/png;base64," + base64.b64encode(shot_path.read_bytes()).decode("ascii")
            except OSError:
                data_uri = ""
        confirmed.append({**r, "screenshot_data_uri": data_uri})
    review = [r for r in rows
              if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _redirect_verification(root: Path) -> dict:
    """verify/redirect.py's output -- same loader shape as _sqli_verification()."""
    for f in (root / "Loot" / "verification" / "redirect" / "redirect_verification.json",
              root / "Loot" / "redirect_verification.json"):
        if f.exists():
            break
    else:
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    confirmed = [r for r in rows if r.get("confirmed")]
    review = [r for r in rows
              if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _idor_verification(root: Path) -> dict:
    """verify/idor.py's output -- same loader shape as _sqli_verification()."""
    for f in (root / "Loot" / "verification" / "idor" / "idor_verification.json",
              root / "Loot" / "idor_verification.json"):
        if f.exists():
            break
    else:
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    confirmed = [r for r in rows if r.get("confirmed")]
    review = [r for r in rows
              if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _rce_verification(root: Path) -> dict:
    """verify/rce.py's output -- same loader shape as _sqli_verification()."""
    for f in (root / "Loot" / "verification" / "rce" / "rce_verification.json",
              root / "Loot" / "rce_verification.json"):
        if f.exists():
            break
    else:
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    confirmed = [r for r in rows if r.get("confirmed")]
    review = [r for r in rows
              if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _debug_logic_verification(root: Path) -> dict:
    """verify/debug_logic.py's output -- same loader shape as _sqli_verification()."""
    for f in (root / "Loot" / "verification" / "debug_logic" / "debug_logic_verification.json",
              root / "Loot" / "debug_logic_verification.json"):
        if f.exists():
            break
    else:
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    confirmed = [r for r in rows if r.get("confirmed")]
    review = [r for r in rows
              if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _graphapi_verification(root: Path) -> dict:
    """verify/graphapi.py's output -- same loader shape as _sqli_verification()."""
    for f in (root / "Loot" / "verification" / "graphapi" / "graphapi_verification.json",
              root / "Loot" / "graphapi_verification.json"):
        if f.exists():
            break
    else:
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "not_run", "confirmed": [], "review": [], "tested": 0}
    confirmed = [r for r in rows if r.get("confirmed")]
    review = [r for r in rows
              if not r.get("confirmed") and r.get("verdict") == "needs_manual_review"]
    status = "ran_confirmed" if confirmed else "ran_no_confirmed"
    return {"status": status, "confirmed": confirmed, "review": review, "tested": len(rows)}


def _attack_surface_map(root: Path) -> dict:
    """Synthesizes the Attack Surface Map tab from Stage 2 (security_headers.json,
    framework_map.txt), Stage 6 (client_side_signals.txt), and Stage 6c
    (api_endpoints.json) -- a read-only summary view, no new data computed
    here (Stage 6c's own anonymous-access probe already did the one new bit
    of active work; grading.py separately escalates a sensitive-looking
    no-auth endpoint into a graded finding -- this tab is the full picture,
    not just what got graded)."""
    auth_rows = []
    sec_headers_file = root / "subdomain" / "security_headers.json"
    if sec_headers_file.exists():
        try:
            auth_data = json.loads(sec_headers_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            auth_data = {}
        for host in sorted(auth_data):
            info = auth_data[host]
            cookies = info.get("cookies") or []
            session_kind = "JWT" if any(c.get("jwt_like") for c in cookies) else (
                "cookie" if cookies else "none observed")
            auth_rows.append({
                "host": host,
                "oauth_providers": info.get("oauth_providers") or [],
                "csp_present": info.get("csp_present", False),
                "csp_policy": info.get("csp_policy", ""),
                "session_kind": session_kind,
                "cookies": cookies,
            })

    client_side_signals: dict[str, list[str]] = {}
    for line in runner.read_lines(root / "JS" / "client_side_signals.txt"):
        label, sep, url = line.partition(": ")
        if sep:
            client_side_signals.setdefault(label, []).append(url)

    frameworks = _load_frameworks_map(root)

    endpoints: list[dict] = []
    status = "not_run"
    api_file = root / "Loot" / "api_endpoints.json"
    if api_file.exists():
        status = "ran"
        try:
            endpoints = json.loads(api_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            endpoints = []

    return {
        "status": status,
        "auth_rows": auth_rows,
        "postmessage_handlers": client_side_signals.get("postmessage_handler", []),
        "postmessage_origin_checks": client_side_signals.get("postmessage_origin_check", []),
        "localstorage_tokens": (client_side_signals.get("localstorage_token_write", [])
                                + client_side_signals.get("localstorage_token_read", [])),
        "sessionstorage_tokens": client_side_signals.get("sessionstorage_token", []),
        "frameworks": frameworks,
        "endpoints": endpoints,
        "endpoints_no_auth": sum(1 for e in endpoints if e.get("auth_required") == "no"),
    }


def _load_frameworks_map(root: Path) -> dict[str, str]:
    out = {}
    for line in runner.read_lines(root / "subdomain" / "framework_map.txt"):
        if " -> " not in line:
            continue
        host, _, fingerprint = line.partition(" -> ")
        out[host.strip()] = fingerprint.strip()
    return out


def _screenshots(root: Path, max_images: int = 40) -> list[dict]:
    rows = []
    count = 0
    for subdir in ("subdomain/eyewitness/screens", "nmap/eyewitness/screens"):
        shots_dir = root / subdir
        if not shots_dir.exists():
            continue
        for png in sorted(shots_dir.glob("*.png")):
            if count >= max_images:
                break
            try:
                data_uri = "data:image/png;base64," + base64.b64encode(png.read_bytes()).decode("ascii")
            except OSError:
                data_uri = ""
            host = png.stem.split(".", 1)[-1] if "." in png.stem else png.stem
            rows.append({"host": png.stem, "data_uri": data_uri, "path": f"{subdir}/{png.name}"})
            count += 1
    return rows


FILE_LIST_TEMPLATE = """
Stage 1 — <code>subdomain/subscraper.txt</code> <code>subfinder.txt</code> <code>urlscan_subs.txt</code> <code>github_subs.txt</code> → <code>all_passive_domain.txt</code> · <code>reverse_dns.txt</code> <code>bruteforce_domain.txt</code> → <code>all_activeScan_domain.txt</code> → <code>all_domain.txt</code><br>
Stage 2 — <code>subdomain/alive_domain.txt</code> <code>login_endpoints.txt</code> <code>framework_map.txt</code><br>
Stage 3 — <code>subdomain/INSCOPE_domain.txt</code> <code>INSCOPE_subdomain_ip.txt</code> <code>OUT_OF_SCOPE_domain.txt</code><br>
Stage 4 — <code>nmap/naabu.txt</code> <code>nmap.txt</code> <code>smap.txt</code> <code>shodan.txt</code><br>
Stage 5 — <code>Loot/katana.txt</code> <code>Loot/gau.txt</code> <code>Loot/cariddi.txt</code> <code>dirbrute/ffuf_&lt;host&gt;.txt</code> <code>subdomain/nowaf_subs.txt</code> <code>403_subs.txt</code><br>
Stage 6b — <code>Loot/params.txt</code> <code>Loot/x8.txt</code> (arjun fallback) · triage: <code>Loot/vuln_candidates/{sqli,xss,lfi,ssrf,redirect,idor,rce,ssti,debug_logic}.txt</code><br>
Stage 6 — <code>JS/js_active.txt</code> <code>js_passive.txt</code> <code>all_js.txt</code> <code>js_live.txt</code> <code>jsleak.txt</code> <code>trufflehog.txt</code> <code>sourcemaps.txt</code> <code>recovered_src/</code> <code>beautified/</code> <code>semgrep.txt</code> (opt-in)<br>
Stage 7 — <code>subdomain/eyewitness/</code> <code>nmap/eyewitness/</code><br>
Stage 8 — <code>MISC/cloud_assets.txt</code> <code>MISC/s3_listing_&lt;bucket&gt;.txt</code><br>
Stage 9 — <code>MISC/*</code> service checks (wpscan/, sslscan.txt, testssl.txt, ssh-audit.txt, ike-scan.txt, subzy.txt, socialhunter.txt, git_exposure.txt, <code>deser_cookies.txt</code>, clickjack_poc.html, opt-in nuclei.txt, nikto_&lt;host&gt;.txt)<br>
Stage 9 — <code>wpscan/&lt;host&gt;.txt</code> <code>MISC/sslscan.txt</code> <code>MISC/testssl.txt</code> <code>MISC/ssh-audit.txt</code> <code>MISC/ike-scan.txt</code> <code>MISC/subzy.txt</code> <code>MISC/socialhunter.txt</code> <code>MISC/clickjack_poc.html</code> <code>MISC/git_exposure.txt</code> <code>MISC/nuclei.txt</code> <code>MISC/nikto_&lt;host&gt;.txt</code> (nuclei/nikto only when <code>--vuln-scan</code> is passed)<br>
Stage 10 — <code>attack_vectors.json</code> <code>attack_vectors.txt</code>
"""


def _focus_areas(root: Path) -> list[dict]:
    """Per-stack manual-testing priorities for the Recon Detail tab, derived
    from knowledge.FRAMEWORK_PROFILES and Stage 2's framework_map.txt."""
    hosts_by_key: dict[str, list[str]] = {}
    for line in runner.read_lines(root / "subdomain" / "framework_map.txt"):
        if " -> " not in line:
            continue
        host, _, fingerprint = line.partition(" -> ")
        for profile in knowledge.match_profiles(fingerprint):
            hosts_by_key.setdefault(profile.key, []).append(host.strip())
        # tech-detect/whatweb name matches (key appears in the fingerprint text)
        lw = fingerprint.lower()
        for profile in knowledge.FRAMEWORK_PROFILES.values():
            if profile.key in lw or profile.label.split()[0].lower() in lw:
                hosts_by_key.setdefault(profile.key, []).append(host.strip())
    panels = []
    for key in sorted(hosts_by_key):
        profile = knowledge.FRAMEWORK_PROFILES[key]
        classes = knowledge.priority_classes(profile)
        top = [(knowledge.BUG_CLASS_LABELS[c], l) for c, l, _ in classes[:4]]
        panels.append({
            "label": profile.label,
            "hosts": sorted(set(hosts_by_key[key])),
            "top": top,
        })
    return panels


def _param_rows(root: Path) -> list[dict]:
    """Loot/params.txt ("name [source] where") merged with parameter
    brute-force hits (Loot/x8.txt; Loot/arjun.txt is the legacy/fallback)."""
    rows: dict[str, dict] = {}
    for line in runner.read_lines(root / "Loot" / "params.txt"):
        name, source, where = (line.split(" ", 2) + ["", ""])[:3]
        row = rows.setdefault(name, {"name": name, "sources": [], "where": where})
        row["sources"].append(source.strip("[]"))
    for fname, label in (("x8.txt", "x8"), ("arjun.txt", "arjun")):
        for line in runner.read_lines(root / "Loot" / fname):
            url, _, params = line.partition(" -> params: ")
            for name in filter(None, params.split(", ")):
                row = rows.setdefault(name, {"name": name, "sources": [], "where": url})
                if label not in row["sources"]:
                    row["sources"].insert(0, label)
                    row["where"] = url
    # Brute-forced hits first: the site answers to them.
    return sorted(rows.values(),
                  key=lambda r: (not any(s in ("x8", "arjun") for s in r["sources"]),
                                 r["name"].lower()))


def _recon_detail(root: Path, vuln_scan: bool) -> dict:
    return {
        "scope_rows": _scope_rows(root),
        "subdomains": runner.read_lines(root / "subdomain" / "all_domain.txt"),
        "alive_rows": _alive_rows(root),
        "port_hosts": _port_hosts(root),
        "js_endpoints": _js_endpoints(root),
        "vuln_candidates": _vuln_candidates(root),
        "ssti_hint": _ssti_hint(root),
        "param_rows": _param_rows(root),
        "focus_areas": _focus_areas(root),
        "deser_rows": _deser_rows(root),
        "wpscan_rows": _wpscan_rows(root),
        "wpscan_hosts": sorted(f.stem for f in (root / "wpscan").glob("*.txt")),
        "ssl_rows": _ssl_rows(root),
        "ike_rows": _ike_rows(root),
        "subzy_rows": _subzy_rows(root),
        "social_rows": _social_rows(root),
        "clickjack_rows": _clickjack_rows(root),
        "sshgit_rows": _sshgit_rows(root),
        "not_run": _not_run(root, vuln_scan),
        "cloud_rows": _cloud_rows(root),
        "cloud_status": _cloud_status(root),
        "screenshots": _screenshots(root),
        "file_list_html": FILE_LIST_TEMPLATE,
    }


# --------------------------------------------------------------- orchestrate

def render_report_v2(engagement_root: Path, target: str, output_path: Path, *, vuln_scan: bool = False) -> Path:
    findings = _load_findings(engagement_root)
    top5 = findings[:5]
    leaked = [f for f in findings if _is_leak(f)]
    vtype_order = [{"slot": VTYPE_SLOT[k], "key": k, "label": label} for k, label in VTYPE_LABELS.items()]

    env = Environment(loader=FileSystemLoader(str(TEMPLATE_DIR)), autoescape=True)
    template = env.get_template("report_v2.html.j2")
    html = template.render(
        run_status=_run_status(engagement_root),
        target=target,
        generated_at=datetime.now().strftime("%Y-%m-%d %H:%M"),
        stats=_stats(engagement_root, findings),
        sev_bars=_severity_bars(findings),
        vt_bars=_vtype_bars(findings),
        vtype_order=vtype_order,
        top5=top5,
        all_findings=findings,
        leaked_findings=leaked,
        recon=_recon_detail(engagement_root, vuln_scan),
        xss_verification=_xss_verification(engagement_root),
        sqli_verification=_sqli_verification(engagement_root),
        lfi_verification=_lfi_verification(engagement_root),
        ssrf_verification=_ssrf_verification(engagement_root),
        ssti_verification=_ssti_verification(engagement_root),
        redirect_verification=_redirect_verification(engagement_root),
        idor_verification=_idor_verification(engagement_root),
        rce_verification=_rce_verification(engagement_root),
        debug_logic_verification=_debug_logic_verification(engagement_root),
        graphapi_verification=_graphapi_verification(engagement_root),
        attack_surface=_attack_surface_map(engagement_root),
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(html, encoding="utf-8")
    return output_path
