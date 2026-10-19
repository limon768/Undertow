"""Stage 5 — Web / URL / Param Discovery for UNDERTOW.

Reads only INSCOPE_domain.txt (Stage 3's locked scope gate output).

  katana (active crawl, sole default)        -> Loot/katana.txt
  gau (archive/passive, sole default)        -> Loot/gau.txt
  merge + dedupe                             -> Loot/urls.txt
  arjun (params, sole default)               -> Loot/arjun.txt
  ffuf (content discovery, sole default)     -> dirbrute/ffuf_<host>.txt (one per host)
  cariddi                                    -> Loot/cariddi.txt
  WAF + 403 detection on in-scope hosts      -> subdomain/nowaf_subs.txt, subdomain/403_subs.txt

  5.1 gf vuln-candidate triage — manual-verification checklist only. Per
  absolute rule 5, these are candidates, never auto-exploited and never shown
  on the graded Attack Vectors report tab:
      sqli/xss/lfi/ssrf/redirect/idor/rce/ssti/debug_logic
      -> Loot/vuln_candidates/<category>.txt
"""
from __future__ import annotations

import json
import subprocess
import urllib.parse
from pathlib import Path

from . import runner
from .runner import StageResult, ToolResult

# Bundled Stage 5 wordlist: common web-path baseline merged with a curated
# quick-hit canary list (~300 high-signal misconfig/endpoint paths), deduped.
# Falls back to a system content-discovery wordlist if the bundled file is missing.
_BUNDLED_FFUF_WORDLIST = Path(__file__).parent.parent / "wordlists" / "wordlist.txt"
_DEFAULT_FFUF_FALLBACK = Path("/usr/share/seclists/Discovery/Web-Content/common.txt")
DEFAULT_FFUF_WORDLIST = _BUNDLED_FFUF_WORDLIST if _BUNDLED_FFUF_WORDLIST.exists() else _DEFAULT_FFUF_FALLBACK
GF_CATEGORIES = ("sqli", "xss", "lfi", "ssrf", "redirect", "idor", "rce", "ssti", "debug_logic")


# --------------------------------------------------------------- 5 · crawl + archive

def _run_katana(inscope_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("katana"):
        return ToolResult(tool="katana", ran=False, error="not installed")
    try:
        proc = subprocess.run(
            ["katana", "-list", str(inscope_file), "-silent", "-d", "3"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool="katana", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    lines = sorted({ln.strip() for ln in proc.stdout.splitlines() if ln.strip()})
    runner.write_lines(outfile, lines)
    return ToolResult(tool="katana", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


def _run_gau(inscope_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("gau"):
        return ToolResult(tool="gau", ran=False, error="not installed")
    hosts = runner.read_lines(inscope_file)
    try:
        proc = subprocess.run(
            ["gau", "--threads", "5"],
            input="\n".join(hosts),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool="gau", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    lines = sorted({ln.strip() for ln in proc.stdout.splitlines() if ln.strip()})
    runner.write_lines(outfile, lines)
    return ToolResult(tool="gau", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


# -------------------------------------------------------------------- params

def _url_host(url: str) -> str:
    try:
        return (urllib.parse.urlparse(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def _inscope_urls(urls_file: Path, inscope_domain_file: Path, out: Path) -> Path:
    """Filter the harvested URL list down to in-scope hostnames only.

    katana/gau legitimately return third-party links seen on customer pages
    (fonts.googleapis.com, adobe.com, social embeds ...) — arjun then actively
    probes them, which is out-of-scope traffic AND crashes arjun's stability
    probe when the first entry is unreachable. Match rule: exact host or a
    subdomain of any in-scope name. Keeps urls.txt complete; writes the
    filtered copy arjun runs from as a hidden derived file.
    """
    inscope = [h.strip().lower() for h in runner.read_lines(inscope_domain_file) if h.strip()]

    def allowed(host: str) -> bool:
        if not host:
            return False
        if host in inscope:
            return True
        return any(host.endswith("." + d) for d in inscope if d and not d.startswith("."))

    kept = []
    for line in runner.read_lines(urls_file):
        if _url_host(line) and urllib.parse.urlparse(line.strip()).scheme in ("http", "https") \
                and allowed(_url_host(line)):
            kept.append(line.strip())
    out.write_text("\n".join(sorted(set(kept))) + ("\n" if kept else ""), encoding="utf-8")
    return out


def _run_arjun(urls_file: Path, inscope_domain_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("arjun"):
        return ToolResult(tool="arjun", ran=False, error="not installed (pipx install arjun)")
    filtered = _inscope_urls(urls_file, inscope_domain_file, outfile.parent / ".arjun_urls_inscope.txt")
    if not filtered.exists() or not runner.read_lines(filtered):
        return ToolResult(tool="arjun", ran=False, error="no in-scope URLs harvested by Stage 5 — arjun skipped")
    timeout = runner.effective_timeout("arjun", timeout)
    json_tmp = outfile.parent / ".arjun_native.json"
    try:
        proc = subprocess.run(
            ["arjun", "-i", str(filtered), "-oJ", str(json_tmp), "-t", "5"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        json_tmp.unlink(missing_ok=True)
        return ToolResult(tool="arjun", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    if not json_tmp.exists():
        err = (proc.stderr or "no output").strip()
        if "Traceback" in err:
            # Show the actual exception line, not the traceback header — the
            # full trace is in RAW/raw_arjun.txt.
            last = err.splitlines()[-1].strip()
            return ToolResult(tool="arjun", ran=True, returncode=proc.returncode,
                              error=f"arjun crash — {last[:180]} (full trace in RAW/raw_arjun.txt)")
        return ToolResult(tool="arjun", ran=True, returncode=proc.returncode, error=err[:200])

    try:
        data = json.loads(json_tmp.read_text())
    except ValueError as exc:
        json_tmp.unlink(missing_ok=True)
        return ToolResult(tool="arjun", ran=True, returncode=proc.returncode, error=f"JSON parse error: {exc}")
    json_tmp.unlink(missing_ok=True)

    lines = []
    # arjun's -oJ schema is {"<url>": {"params": [...], ...}, ...}
    for url, info in sorted(data.items()):
        params = info.get("params", info) if isinstance(info, dict) else info
        if params:
            lines.append(f"{url} -> params: {', '.join(params)}")

    runner.write_lines(outfile, lines)
    return ToolResult(tool="arjun", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


# ---------------------------------------------------------- content discovery

def _run_ffuf_host(host: str, wordlist: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    json_tmp = outfile.parent / f".ffuf_native_{host}.json"
    try:
        proc = subprocess.run(
            [
                "ffuf", "-u", f"https://{host}/FUZZ", "-w", str(wordlist),
                "-mc", "200,204,301,302,307,401,403",
                "-ac", "-s", "-of", "json", "-o", str(json_tmp),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        json_tmp.unlink(missing_ok=True)
        return ToolResult(tool="ffuf", ran=True, error=f"timeout after {timeout}s ({host})")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    if not json_tmp.exists():
        return ToolResult(tool="ffuf", ran=True, returncode=proc.returncode, error=f"no output for {host}")

    try:
        data = json.loads(json_tmp.read_text())
    except ValueError as exc:
        json_tmp.unlink(missing_ok=True)
        return ToolResult(tool="ffuf", ran=True, returncode=proc.returncode, error=f"JSON parse error ({host}): {exc}")
    json_tmp.unlink(missing_ok=True)

    lines = []
    for r in data.get("results", []):
        word = (r.get("input", {}) or {}).get("FUZZ", "")
        status = r.get("status", "")
        lines.append(f"/{word} [{status}]")

    runner.write_lines(outfile, sorted(set(lines)))
    return ToolResult(tool="ffuf", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines), detail=host)


def _run_ffuf(hosts: list[str], outdir: Path, wordlist: Path | None, timeout: int, engagement_root: Path) -> list[ToolResult]:
    wl = wordlist or DEFAULT_FFUF_WORDLIST
    if not runner.have("ffuf"):
        return [ToolResult(tool="ffuf", ran=False, error="not installed")]
    if not wl.exists():
        return [ToolResult(tool="ffuf", ran=False, error=f"wordlist not found: {wl}")]

    outdir.mkdir(parents=True, exist_ok=True)
    return [_run_ffuf_host(host, wl, outdir / f"ffuf_{host}.txt", timeout, engagement_root) for host in hosts]


# ------------------------------------------------------------------- cariddi

def _run_cariddi(inscope_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("cariddi"):
        return ToolResult(tool="cariddi", ran=False, error="not installed")
    hosts = runner.read_lines(inscope_file)
    try:
        proc = subprocess.run(
            ["cariddi", "-e", "-err"],
            input="\n".join(hosts),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool="cariddi", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    lines = [ln.rstrip() for ln in proc.stdout.splitlines() if ln.strip()]
    runner.write_lines(outfile, lines)
    return ToolResult(tool="cariddi", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


# ------------------------------------------------------------------ WAF/403

def _run_waf_403_split(inscope_file: Path, outdir: Path, timeout: int, engagement_root: Path) -> list[ToolResult]:
    if not runner.have("httpx"):
        return [ToolResult(tool="httpx-waf", ran=False, error="not installed")]
    hosts = runner.read_lines(inscope_file)
    try:
        proc = subprocess.run(
            ["httpx", "-cdn", "-sc", "-json", "-silent", "-timeout", "5", "-retries", "0"],
            input="\n".join(hosts),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, "waf_403_probe.txt", exc.stdout or "", exc.stderr or "")
        return [ToolResult(tool="httpx-waf", ran=True, error=f"timeout after {timeout}s")]

    runner.save_raw(engagement_root, "waf_403_probe.txt", proc.stdout, proc.stderr)
    nowaf, has_403 = [], []
    for line in proc.stdout.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        host = data.get("host", data.get("input", "")).strip()
        if not host:
            continue
        if str(data.get("status_code", "")) == "403":
            has_403.append(host)
        if not data.get("cdn", False):
            nowaf.append(host)

    nowaf_file = outdir / "nowaf_subs.txt"
    sub403_file = outdir / "403_subs.txt"
    runner.write_lines(nowaf_file, sorted(set(nowaf)))
    runner.write_lines(sub403_file, sorted(set(has_403)))
    return [
        ToolResult(tool="httpx-waf", ran=True, returncode=proc.returncode, outfile=nowaf_file, lines=len(set(nowaf))),
        ToolResult(tool="httpx-403", ran=True, returncode=proc.returncode, outfile=sub403_file, lines=len(set(has_403))),
    ]


# --------------------------------------------------------- 5.1 gf vuln triage

def _run_gf(category: str, urls_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("gf"):
        return ToolResult(tool=f"gf-{category}", ran=False, error="not installed")
    urls = runner.read_lines(urls_file)
    try:
        proc = subprocess.run(
            ["gf", category],
            input="\n".join(urls),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool=f"gf-{category}", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    lines = sorted({ln.strip() for ln in proc.stdout.splitlines() if ln.strip()})
    runner.write_lines(outfile, lines)
    return ToolResult(tool=f"gf-{category}", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


# --------------------------------------------------------------- orchestrate

def run_stage5(
    inscope_domain_file: Path,
    engagement_root: Path,
    *,
    timeout: int = 300,
    ffuf_wordlist: Path | None = None,
) -> StageResult:
    loot_dir = engagement_root / "Loot"
    dirbrute_dir = engagement_root / "dirbrute"
    subdomain_dir = engagement_root / "subdomain"
    loot_dir.mkdir(parents=True, exist_ok=True)

    stage = StageResult(stage="Stage 5 — Web/URL/Param Discovery")

    hosts = runner.read_lines(inscope_domain_file)
    if not hosts:
        stage.add(ToolResult(tool="web_discovery", ran=False, error="INSCOPE_domain.txt is empty — nothing to crawl"))
        return stage

    katana_r = stage.add(_run_katana(inscope_domain_file, loot_dir / "katana.txt", timeout, engagement_root))
    gau_r = stage.add(_run_gau(inscope_domain_file, loot_dir / "gau.txt", timeout, engagement_root))

    url_sources = [r.outfile for r in (katana_r, gau_r) if r.outfile]
    urls_file = runner.merge_dedupe(url_sources, loot_dir / "urls.txt")
    stage.outputs["urls"] = urls_file

    stage.add(_run_arjun(urls_file, inscope_domain_file, loot_dir / "arjun.txt", timeout, engagement_root))

    for r in _run_ffuf(hosts, dirbrute_dir, ffuf_wordlist, timeout, engagement_root):
        stage.add(r)

    stage.add(_run_cariddi(inscope_domain_file, loot_dir / "cariddi.txt", timeout, engagement_root))

    for r in _run_waf_403_split(inscope_domain_file, subdomain_dir, timeout, engagement_root):
        stage.add(r)

    vuln_dir = loot_dir / "vuln_candidates"
    vuln_dir.mkdir(parents=True, exist_ok=True)
    for category in GF_CATEGORIES:
        stage.add(_run_gf(category, urls_file, vuln_dir / f"{category}.txt", timeout, engagement_root))

    return stage
