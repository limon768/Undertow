"""Stage 10 — Grading / Attack Vector Scoring for UNDERTOW (core deliverable).

Reads the output files Stages 2–9 actually produced, grades each finding
Critical/High/Medium/Low/Info with a one-line rationale, and sorts the whole
list most-likely-vulnerable -> least-likely (absolute rule 7 — that ranking,
not raw counts, is the report's primary view).

vtype is one of the 8 fixed categorical slots (CLAUDE.md's report-design
mandate, capped at 8, do not add a 9th without dropping/merging one):
  secret / misconfig / takeover / outdated / tls / access / injection / network

Absolute rule 5: Loot/vuln_candidates/* (gf-pattern matches) are a manual-
verification checklist, never auto-graded, and this module never reads that
directory. OSINT / email gathering is intentionally out of the graded
pipeline — that data feeds manual engagement processes, never a graded vuln.

Output: attack_vectors.json (full structured list, for Stage 11's report) and
attack_vectors.txt (human-readable ranked summary) at the engagement root.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass
from pathlib import Path

from . import jsleak_parse, knowledge, runner, wpscan_parse
from .knowledge import DANGEROUS_PATHS, FRAMEWORK_PROFILES  # single source of truth: modules/knowledge.py

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
VTYPE_LABELS = {
    "secret": "Exposed Secret / Leak",
    "misconfig": "Misconfiguration",
    "takeover": "Subdomain Takeover",
    "outdated": "Outdated Software / CVE",
    "tls": "SSL/TLS Weakness",
    "access": "Access Control / Open Panel",
    "injection": "Injection (SQLi/XSS)",
    "network": "Network / Other Exposure",
}
RISKY_PORTS = {
    "21": ("FTP exposed externally — cleartext credentials and data", "medium", "network"),
    "23": ("Telnet exposed externally — unencrypted admin access", "high", "network"),
    "3389": ("RDP exposed externally", "medium", "access"),
    "5900": ("VNC exposed externally", "high", "access"),
    "1433": ("MSSQL exposed externally", "medium", "network"),
    "3306": ("MySQL exposed externally", "medium", "network"),
    "5432": ("PostgreSQL exposed externally", "medium", "network"),
}
SENSITIVE_PATH_RE = re.compile(r"\.(env|git|sql|bak|zip|tar|gz|old|swp|config)\b|backup|\.env", re.IGNORECASE)


def _load_frameworks(root: Path) -> dict[str, str]:
    """Parse Stage 2's subdomain/framework_map.txt into {host: fingerprint}.

    Line shape is "<host> -> <Tech, Tech | server: nginx>" (same arrow
    convention as reverse_dns.txt). Values stay verbatim so graders can
    substring-match framework names case-insensitively.
    """
    out = {}
    for line in runner.read_lines(root / "subdomain" / "framework_map.txt"):
        if " -> " not in line:
            continue
        host, _, fingerprint = line.partition(" -> ")
        out[host.strip().lower()] = fingerprint.strip()
    return out


# ------------------------------------- per-stack manual test plan (Stage 10)

def _profiles_for_fingerprint(fingerprint: str) -> list:
    """Profiles whose key or label appears in a Stage 2/whatweb fingerprint
    string (e.g. 'Laravel, PHP/8.2 | server: nginx')."""
    lw = (fingerprint or "").lower()
    out = []
    for profile in FRAMEWORK_PROFILES.values():
        if profile.key in lw or profile.label.split()[0].lower() in lw:
            out.append(profile)
    return out


def _write_manual_test_plan(root: Path, frameworks: dict[str, str]) -> Path | None:
    """Derived analysis (not a tool output, not a graded finding): per-stack
    prioritized manual-testing checklist. Manual-verification tier per rule 5
    — confirmation is the operator's job; severity levels here are the stack's
    *frequency* as a root cause, not a graded asset finding."""
    profile_hosts: dict[str, list[str]] = {}
    for host, fingerprint in frameworks.items():
        for profile in _profiles_for_fingerprint(fingerprint):
            profile_hosts.setdefault(profile.key, []).append(host)
    if not profile_hosts:
        return None

    lines = [
        "# Per-stack manual test plan — auto-derived from Stage 2 fingerprints",
        "# Hypotheses to confirm manually; never auto-graded (rule 5). Priority",
        "# reflects how often a bug class is the root cause on a given stack.",
        "",
    ]
    for key in sorted(profile_hosts):
        profile = FRAMEWORK_PROFILES[key]
        hosts = sorted(set(profile_hosts[key]))
        lines.append(f"== {profile.label} — {len(hosts)} host(s): {', '.join(hosts)}")
        if profile.config_files:
            lines.append(f"   config paths worth confirming exposure: {', '.join(profile.config_files)}")
        priorities = {}
        for cls, level, why in knowledge.priority_classes(profile):
            priorities.setdefault(level, []).append((cls, why))
        for level in ("high", "moderate", "conditional"):
            entries = priorities.get(level)
            if not entries:
                continue
            heading = {
                "high": "   confirm first (no built-in mitigation / frequent root cause):",
                "moderate": "   then (foot-guns, mitigable):",
                "conditional": "   conditional (depends on app config):",
            }[level]
            lines.append(heading)
            for idx, (cls, why) in enumerate(entries, 1):
                lines.append(f"     {idx}. [{knowledge.BUG_CLASS_LABELS[cls]}] {why}")
        if profile.recon_endpoints:
            lines.append(f"   endpoints worth checking manually: {', '.join(profile.recon_endpoints)}")
        lines.append("")
    lines.append("Note: stack focus is guidance, not coverage — uncovered stacks")
    lines.append("fall back to the generic web checklist in the vuln-candidates dir.")

    outfile = root / "Loot" / "manual_test_plan.txt"
    outfile.parent.mkdir(parents=True, exist_ok=True)
    runner.write_lines(outfile, lines)
    return outfile



@dataclass
class Finding:
    severity: str
    vtype: str
    title: str
    asset: str
    rationale: str
    stage: str

    def vtype_label(self) -> str:
        return VTYPE_LABELS.get(self.vtype, self.vtype)


# ------------------------------------------------------------- Stage 2 + 4

def _grade_login_endpoints(root: Path) -> list[Finding]:
    f = root / "subdomain" / "login_endpoints.txt"
    return [
        Finding("info", "access", "Possible admin/login panel discovered", line, "Title metadata suggests an authentication endpoint — confirm exposure is intentional.", "Alive Host Discovery")
        for line in runner.read_lines(f)
    ]


def _grade_shodan(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "nmap" / "shodan.txt"):
        m = re.match(r"^(\S+)\s*\|\s*org:\s*(.*?)\s*\|\s*vulns:\s*(.*)$", line)
        if not m or m.group(3).strip() == "none indexed":
            continue
        ip, vulns = m.group(1), m.group(3).strip()
        findings.append(Finding(
            "high", "outdated", f"Shodan-indexed CVE(s) on {ip}", ip,
            f"{vulns} (Shodan-indexed — unconfirmed, verify manually before reporting as exploitable).",
            "Port Scan",
        ))
    return findings


def _grade_risky_ports(root: Path) -> list[Finding]:
    xml_path = root / "nmap" / ".nmap_raw.xml"
    if not xml_path.exists():
        return []
    try:
        xml_root = ET.fromstring(xml_path.read_text())
    except ET.ParseError:
        return []
    findings = []
    for host_el in xml_root.findall("host"):
        addr_el = host_el.find("address")
        if addr_el is None:
            continue
        ip = addr_el.get("addr", "")
        for port_el in host_el.findall(".//port"):
            portid = port_el.get("portid", "")
            if portid not in RISKY_PORTS:
                continue
            state_el = port_el.find("state")
            if state_el is None or state_el.get("state") != "open":
                continue
            title, severity, vtype = RISKY_PORTS[portid]
            findings.append(Finding(severity, vtype, title, f"{ip}:{portid}", f"{title} — restrict to VPN/allowlisted sources if business need exists.", "Port Scan"))
    return findings


# ------------------------------------------------------------- Stage 5

def _grade_nowaf(root: Path) -> list[Finding]:
    return [
        Finding("info", "misconfig", "No CDN/WAF detected fronting this host", h, "Direct-to-origin exposure — no edge filtering layer observed.", "Web Discovery")
        for h in runner.read_lines(root / "subdomain" / "nowaf_subs.txt")
    ]


def _grade_ffuf(root: Path, frameworks: dict[str, str] | None = None) -> list[Finding]:
    """Grade content-discovery hits, most-specific first.

    1. Exact match against the curated dangerous-path/leak manifest — tailored
       severity + framework-aware rationale.
    2. Fallback: generic sensitive-path regex from before (backups, .sql, ...).
    """
    frameworks = frameworks or {}
    findings = []
    dirbrute = root / "dirbrute"
    if not dirbrute.exists():
        return findings
    for f in sorted(dirbrute.glob("ffuf_*.txt")):
        host = f.stem.removeprefix("ffuf_")
        fw = frameworks.get(host.lower(), "") or frameworks.get(
            host.removeprefix("www.").lower(), "")
        fw_tag = f" Fingerprinted as {fw.split(' | ')[0]}." if fw else ""
        for line in runner.read_lines(f):
            m = re.match(r"^(/\S*)\s*[\[(](\d+)", line)
            if not m:
                continue
            path = m.group(1)
            if m.group(2) in ("401", "403") and re.fullmatch(r"/(admin|administrator)/?", path, re.IGNORECASE):
                finding = Finding("info", "access", "Admin area present (access denied)",
                                  f"{host}{path.rstrip('/')}",
                                  f"Returns {m.group(2)} — test access control manually.{fw_tag}", "Web Discovery")
                if not any(f.asset == finding.asset for f in findings):
                    findings.append(finding)
                continue
            if m.group(2) != "200":
                continue
            if path.lower().endswith("/jwks.json") and "[size 0]" not in line:
                findings.append(Finding("info", "access", "JSON Web Key Set published", f"{host}{path}",
                                        "Often intentional. Check that it holds public keys only and that token "
                                        "verification cannot be tricked into using them.", "Web Discovery"))
                continue
            # A 200 with no body exposes nothing (e.g. wp-config.php executed
            # by PHP) — keep it visible, but never grade it as a leak.
            if "[size 0]" in line:
                if SENSITIVE_PATH_RE.search(path) or any(re.search(d[0], path, re.IGNORECASE) for d in DANGEROUS_PATHS):
                    findings.append(Finding(
                        "info", "misconfig", "Sensitive path returns an empty response",
                        f"{host}{path}",
                        f"HTTP 200 with a 0-byte body — the path answers, but no content was exposed.{fw_tag}",
                        "Web Discovery",
                    ))
                continue
            for pattern, severity, vtype, title, rationale, fw_overrides in DANGEROUS_PATHS:
                if not re.search(pattern, path, re.IGNORECASE):
                    continue
                sev, vt, why = severity, vtype, rationale
                for fw_sub, (os_sev, os_vtype, os_why) in fw_overrides.items():
                    if fw_sub in fw.lower():
                        sev, vt, why = os_sev, os_vtype, os_why
                        break
                findings.append(Finding(
                    sev, vt, title, f"{host}{path}",
                    f"{why}{fw_tag}", "Web Discovery",
                ))
                break
            else:
                if SENSITIVE_PATH_RE.search(path):
                    findings.append(Finding(
                        "medium", "misconfig", "Sensitive-looking path discovered via content bruteforce",
                        f"{host}{path}",
                        f"Filename pattern suggests a backup/config/VCS file — confirm and remediate exposure.{fw_tag}",
                        "Web Discovery",
                    ))
    return findings


def _grade_deser_cookies(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "MISC" / "deser_cookies.txt"):
        if line.startswith("#") or "info only" in line:
            continue  # legend + ungraded context lines (JWT with a sane algorithm)
        asset, sep, rest = line.partition(" -> ")
        if not sep:
            continue
        if "alg:none" in line:
            findings.append(Finding(
                "high", "access", "JWT with alg:none observed", asset.strip(),
                "Unsigned JWT — claims unverifiable; classic none/RS256→HS256 forgery surface.", "Service Checks",
            ))
        else:
            findings.append(Finding(
                "high", "injection", "Serialization format fingerprinted in cookie", asset.strip(),
                rest.strip() + " — verify the value is user-controlled and reaches a deserializer.", "Service Checks",
            ))
    return findings


def _grade_cariddi(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "Loot" / "cariddi.txt"):
        if "index of" in line.lower() or "directory listing" in line.lower():
            asset = line.split(" -> ", 1)[0] if " -> " in line else line
            findings.append(Finding("medium", "misconfig", "Directory listing enabled", asset, "Exposes file/directory structure to any unauthenticated visitor.", "Web Discovery"))
    return findings


# ------------------------------------------------------------- Stage 6

def _grade_jsleak_trufflehog(root: Path) -> list[Finding]:
    js_dir = root / "JS"
    verified_urls = set()
    for line in runner.read_lines(js_dir / "trufflehog.txt"):
        asset, _, rest = line.partition(" : ")
        if "VERIFIED LIVE" in rest:
            verified_urls.add(asset)

    findings = []
    for line in runner.read_lines(js_dir / "trufflehog.txt"):
        asset, _, rest = line.partition(" : ")
        verified = "VERIFIED LIVE" in rest
        findings.append(Finding(
            "critical" if verified else "medium", "secret",
            "Live credential found in JS" if verified else "Possible credential found in JS (unverified)",
            asset, rest.strip(), "JS Analysis",
        ))

    severities = {name: severity for name, severity, _ in knowledge.JS_SECRET_PATTERNS}
    for name, value, asset in jsleak_parse.secrets(runner.read_lines(js_dir / "jsleak.txt")):
        if asset in verified_urls:
            continue  # already graded (and escalated) via trufflehog above
        findings.append(Finding(
            severities.get(name, "medium"), "secret", f"{name} found in JS", asset,
            f"{jsleak_parse.redact(value)} — pattern match, not verified live; full value in JS/jsleak.txt.",
            "JS Analysis",
        ))
    return findings


SEMGREP_ASSET_RE = re.compile(r"^(https?://\S+\.js|[\w./-]+\.js)$")


def _grade_semgrep(root: Path) -> list[Finding]:
    text = (root / "JS" / "semgrep.txt")
    if not text.exists():
        return []
    findings = []
    current_asset = "beautified/recovered JS"  # fallback if semgrep's own file-path line isn't recognized
    for line in text.read_text(errors="replace").splitlines():
        stripped = line.strip()
        asset_m = SEMGREP_ASSET_RE.match(stripped)
        if asset_m:
            current_asset = asset_m.group(1)
            continue
        m = re.match(r"^❯❱\s*(\S+)", stripped)
        if not m:
            continue
        rule_id = m.group(1)
        vtype = "injection" if re.search(r"sqli|xss|ssrf|inject", rule_id, re.IGNORECASE) else "misconfig"
        findings.append(Finding("low", vtype, f"Semgrep finding: {rule_id}", current_asset, "Flagged on de-minified JS — semgrep has a weak hit rate on black-box JS, manually verify relevance.", "JS Analysis"))
    return findings


# ------------------------------------------------------------- Stage 8

def _grade_cloud_assets(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "MISC" / "cloud_assets.txt"):
        if "PUBLIC" not in line:
            continue
        parts = [p.strip() for p in line.split("|")]
        asset = parts[1] if len(parts) > 1 else line
        findings.append(Finding("high", "misconfig", "Publicly listable cloud storage bucket", asset, "Anyone can enumerate (and potentially read) bucket contents — audit for sensitive data.", "Cloud Assets"))
    return findings


# ------------------------------------------------------------- Stage 9

def _grade_wpscan(root: Path) -> list[Finding]:
    findings = []
    wpdir = root / "wpscan"
    if not wpdir.exists():
        return findings

    def add(severity, vtype, title, asset, rationale):
        findings.append(Finding(severity, vtype, title, asset, rationale, "WPScan"))

    for f in sorted(wpdir.glob("*.txt")):
        host = f.stem
        report = wpscan_parse.parse(runner.read_lines(f))
        for item in report.items:
            label = item.name if item.kind == "core" else f"{item.kind} {item.name}"
            asset = f"{host} ({label} {item.version})"
            for vuln in item.vulns:
                caveat = " (version not detected, confirm it applies)" if item.version == "?" else ""
                add("high", "outdated", f"Vulnerable WordPress {item.kind}", asset, vuln + caveat)
            if item.status in ("Insecure", "Outdated"):
                add("medium", "outdated", f"{item.status} WordPress core version", asset,
                    f"WPScan rates core {item.version} as {item.status.lower()}.")
            elif item.latest and not item.vulns:
                add("low", "outdated", f"Outdated WordPress {item.kind}", asset,
                    f"Latest version is {item.latest}.")
            if item.directory_listing:
                add("medium", "misconfig", "Directory listing enabled", asset,
                    "Exposes file/directory structure to any unauthenticated visitor.")
        if report.users:
            add("low", "access", "WordPress usernames enumerable", host,
                f"{len(report.users)} user(s): {', '.join(report.users[:10])} — usable for password attacks.")
    return findings


# ------------------------------------------------- software versions (2 + 4)

def _software_inventory(root: Path) -> list[tuple[str, str]]:
    """(asset, software string) pairs from Stage 2 fingerprints and Stage 4 nmap."""
    pairs = list(_load_frameworks(root).items())
    xml_path = root / "nmap" / ".nmap_raw.xml"
    if not xml_path.exists():
        return pairs
    try:
        xml_root = ET.fromstring(xml_path.read_text())
    except ET.ParseError:
        return pairs
    for host_el in xml_root.findall("host"):
        addr_el = host_el.find("address")
        if addr_el is None:
            continue
        for port_el in host_el.findall(".//port"):
            state_el = port_el.find("state")
            service_el = port_el.find("service")
            if state_el is None or state_el.get("state") != "open" or service_el is None:
                continue
            product, version = service_el.get("product", ""), service_el.get("version", "")
            if product and version:
                asset = f"{addr_el.get('addr', '')}:{port_el.get('portid', '')}"
                pairs.append((asset, f"{product}/{version}"))
    return pairs


def _grade_js_libraries(root: Path) -> list[Finding]:
    why = {label: text for label, _, _, _, text in knowledge.JS_LIBRARIES}
    findings = []
    for line in runner.read_lines(root / "JS" / "js_libraries.txt"):
        label, version, url = (line.split(" ", 2) + ["", ""])[:3]
        if label in why:
            findings.append(Finding("medium", "outdated", f"Outdated JavaScript library: {label} {version}",
                                    url, why[label], "JS Analysis"))
    return findings


def _grade_unsupported_software(root: Path) -> list[Finding]:
    findings = {}
    for asset, software in _software_inventory(root):
        for name, version in knowledge.unsupported_software(software):
            findings[(asset, name, version)] = Finding(
                "medium", "outdated", f"Unsupported software: {name} {version}", asset,
                "Past upstream end of support — confirm the version and check for vendor backports or extended support.",
                "Software Inventory",
            )
    return list(findings.values())


def _grade_version_disclosure(root: Path) -> list[Finding]:
    findings = []
    for host, fingerprint in _load_frameworks(root).items():
        techs, _, server = fingerprint.partition("server: ")
        if re.search(r"/\d", server):
            findings.append(Finding("low", "misconfig", "Server header discloses software version", host,
                                    f"Server: {server} — helps an attacker match known CVEs.", "Alive Host Discovery"))
            continue
        versions = re.findall(r"[^,|]+:\d[\w.]*", techs)
        if versions:
            findings.append(Finding("info", "misconfig", "Software versions fingerprinted", host,
                                    ", ".join(v.strip() for v in versions), "Alive Host Discovery"))
    return findings


def _grade_ssl(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "MISC" / "sslscan.txt"):
        if line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 3:
            continue
        asset, tls10, tls11 = parts[0], parts[1], parts[2]
        if tls10 == "Yes":
            findings.append(Finding("low", "tls", "TLSv1.0 enabled", asset, "Deprecated protocol — vulnerable to known downgrade/cipher attacks.", "Service Checks"))
        if tls11 == "Yes":
            findings.append(Finding("low", "tls", "TLSv1.1 enabled", asset, "Deprecated protocol — should be disabled per current best practice.", "Service Checks"))
    for line in runner.read_lines(root / "MISC" / "testssl.txt"):
        if "no notable issues flagged" in line or " -> timeout after" in line or line.endswith(" -> not completed"):
            continue
        asset = line.split(" -> ", 1)[0] if " -> " in line else line
        findings.append(Finding("medium", "tls", "TLS configuration issue(s) flagged", asset, line.split(" -> ", 1)[-1], "Service Checks"))
    return findings


def _grade_ssh_audit(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "MISC" / "ssh-audit.txt"):
        if "weak algorithm" in line.lower():
            asset = line.split(" -> ", 1)[0]
            findings.append(Finding("low", "misconfig", "Weak SSH algorithm(s) offered", asset, line.split(" -> ", 1)[-1], "Service Checks"))
    return findings


def _grade_ike(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "MISC" / "ike-scan.txt"):
        if line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) < 2 or parts[1] != "Yes":
            continue
        asset = parts[0]
        findings.append(Finding("high", "access", "IKE aggressive mode enabled, PSK hash retrievable", asset, "Aggressive mode leaks a crackable PSK hash to any unauthenticated peer.", "Service Checks"))
    return findings


def _grade_subzy(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "MISC" / "subzy.txt"):
        if line.startswith("#") or "100%" not in line:
            continue
        asset = line.split()[0]
        findings.append(Finding("critical", "takeover", "Dangling DNS record — subdomain takeover possible", asset, "subzy fingerprint match against an unclaimed provider-side resource — verify manually before claiming.", "Service Checks"))
    return findings


def _grade_socialhunter(root: Path) -> list[Finding]:
    f = root / "MISC" / "socialhunter.txt"
    if not f.exists():
        return []
    findings = []
    for line in runner.read_lines(f):
        if line.startswith("#"):
            continue
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        findings.append(Finding("low", "misconfig", "Broken social media link (account squatting risk)", parts[0], f"Linked account {parts[1]} appears unclaimed/suspended.", "Service Checks"))
    return findings


def _grade_git_exposure(root: Path) -> list[Finding]:
    findings = []
    for line in runner.read_lines(root / "MISC" / "git_exposure.txt"):
        if "EXPOSED" in line:
            asset = line.split(" -> ", 1)[0]
            findings.append(Finding("high", "misconfig", ".git directory exposed", asset, "Source history/config may be fully downloadable — high risk of credential/source disclosure.", "Service Checks"))
    return findings


def _grade_clickjack(root: Path) -> list[Finding]:
    f = root / "MISC" / "clickjack_poc.html"
    if not f.exists():
        return []
    findings = []
    for m in re.finditer(r"<!-- (\S+): Vulnerable=Yes \((.+?)\) -->", f.read_text(errors="replace")):
        findings.append(Finding("medium", "misconfig", "Missing clickjacking protection", m.group(1), f"{m.group(2)} — page can be framed by any third-party site.", "Service Checks"))
    return findings


NUCLEI_SEVERITY_RE = re.compile(r"\[(critical|high|medium|low|info)\]", re.IGNORECASE)


def _grade_nuclei(root: Path, filename: str, stage_label: str) -> list[Finding]:
    f = root / "MISC" / filename
    if not f.exists():
        f = root / "JS" / filename
    findings = []
    for line in runner.read_lines(f):
        m = NUCLEI_SEVERITY_RE.search(line)
        severity = m.group(1).lower() if m else "info"
        findings.append(Finding(severity, "misconfig", "nuclei template match", line.strip(), line.strip(), stage_label))
    return findings


# Path-naming heuristic only — "/api/admin/..." returning 200 anonymously is
# worth a manual look, but the name alone isn't proof the data is sensitive
# (plenty of apps have an intentionally public /api/user-count or similar).
SENSITIVE_ENDPOINT_RE = re.compile(
    r"/(admin|internal|manage|account|user|profile|settings|config|private|"
    r"dashboard|billing|payment|order|employee|staff|hr)s?(?:[/?]|$)", re.IGNORECASE)


def _grade_attack_surface(root: Path) -> list[Finding]:
    """Stage 6c's anonymous-access probe (Loot/api_endpoints.json): an
    endpoint whose path looks like it should require auth (admin/account/
    internal/etc.) but came back with real data and zero auth signal
    (no 401/403, no login redirect) at all is worth surfacing on the graded
    report, not left as recon-only data on the Attack Surface Map tab. Kept
    at medium, not high — the path-name heuristic is suggestive, not proof,
    and the rationale says so explicitly rather than overclaiming."""
    f = root / "Loot" / "api_endpoints.json"
    if not f.exists():
        return []
    try:
        rows = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    findings = []
    for r in rows:
        if r.get("auth_required") != "no" or not SENSITIVE_ENDPOINT_RE.search(r.get("url", "")):
            continue
        findings.append(Finding(
            "medium", "access", "Sensitive-looking endpoint reachable with no auth",
            r["url"],
            f"Anonymous {r['method']} request (no cookies/session) returned "
            f"{r.get('note', 'HTTP 200')} with no login/401/403 signal at all. The path name "
            "suggests this should require authentication — confirm manually before treating "
            "this as a confirmed access-control bypass; naming alone isn't proof the data "
            "returned is actually sensitive.",
            "Attack Surface Mapping",
        ))
    return findings


NIKTO_BANNER_RE = re.compile(
    r"^\+ (Target\b|Start Time|End Time|Server:|SSL Info|Platform|Multiple IPs|Root page|No CGI Directories|"
    r"Scan terminated|Message:|\d+ (requests?|hosts?\(s\)|host\(s\)|items?))", re.IGNORECASE)


def _grade_nikto(root: Path) -> list[Finding]:
    findings = []
    misc = root / "MISC"
    if not misc.exists():
        return findings
    for f in sorted(misc.glob("nikto_*.txt")):
        host = f.stem.removeprefix("nikto_")
        for line in runner.read_lines(f):
            # findings are "+ ..." lines; the rest of those are run banners
            if line.startswith("+ ") and not NIKTO_BANNER_RE.match(line):
                findings.append(Finding("medium", "misconfig", "Nikto finding", host, line.strip()[:200], "Service Checks"))
    return findings


# --------------------------------------------------------------- orchestrate

GRADERS = [
    _grade_login_endpoints, _grade_shodan, _grade_risky_ports,
    _grade_nowaf, _grade_cariddi, _grade_deser_cookies,
    _grade_jsleak_trufflehog, _grade_semgrep,
    _grade_cloud_assets, _grade_js_libraries,
    _grade_wpscan, _grade_ssl, _grade_ssh_audit, _grade_ike, _grade_subzy,
    _grade_socialhunter, _grade_git_exposure, _grade_clickjack,
    _grade_unsupported_software, _grade_version_disclosure,
    _grade_attack_surface,
]


def run_stage10(engagement_root: Path, *, vuln_scan: bool = False) -> list[Finding]:
    """Reads every graded source file Stages 2-9 may have produced and returns
    the full finding list, sorted most-likely-vulnerable -> least-likely
    (severity first, then vtype slot order as a stable tie-break).

    Stage 2's framework_map.txt is loaded first and passed to the ffuf grader,
    whose manifest entries override severity/rationale per detected framework
    (e.g. a .env hit on a Laravel host grades critical, not high). The same
    fingerprint map also derives the per-stack manual test plan written to
    Loot/manual_test_plan.txt.

    Writes attack_vectors.json + attack_vectors.txt to the engagement root.
    """
    findings: list[Finding] = []
    for grader in GRADERS:
        findings.extend(grader(engagement_root))
    frameworks = _load_frameworks(engagement_root)
    findings.extend(_grade_ffuf(engagement_root, frameworks))
    _write_manual_test_plan(engagement_root, frameworks)

    if vuln_scan:
        findings.extend(_grade_nuclei(engagement_root, "nuclei.txt", "Service Checks"))
        findings.extend(_grade_nuclei(engagement_root, "nuclei_js.txt", "JS Analysis"))
        findings.extend(_grade_nikto(engagement_root))

    vtype_rank = {k: i for i, k in enumerate(VTYPE_LABELS)}
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), vtype_rank.get(f.vtype, 9)))

    json_path = engagement_root / "attack_vectors.json"
    json_path.write_text(json.dumps(
        [{"rank": i + 1, **asdict(f), "vtype_label": f.vtype_label()} for i, f in enumerate(findings)],
        indent=2,
    ), encoding="utf-8")

    txt_path = engagement_root / "attack_vectors.txt"
    lines = [f"# {len(findings)} finding(s), ranked most-likely-vulnerable -> least-likely", ""]
    for i, f in enumerate(findings, 1):
        lines.append(f"{i:>3}. [{f.severity.upper():<8}] [{f.vtype_label():<28}] {f.title}")
        lines.append(f"       asset: {f.asset}")
        lines.append(f"       why:   {f.rationale}")
        lines.append(f"       stage: {f.stage}")
        lines.append("")
    runner.write_lines(txt_path, lines)

    return findings
