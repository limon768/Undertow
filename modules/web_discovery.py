"""Stage 5 — Web / URL Discovery for UNDERTOW.

Reads only INSCOPE_domain.txt (Stage 3's locked scope gate output).

  katana (active crawl, sole default)        -> Loot/katana.txt
  gau (archive/passive, sole default)        -> Loot/gau.txt
  merge + dedupe                             -> Loot/urls.txt
  ffuf (content discovery, sole default)     -> dirbrute/ffuf_<host>.txt (one per host)
  cariddi                                    -> Loot/cariddi.txt
  WAF + 403 detection on in-scope hosts      -> subdomain/nowaf_subs.txt, subdomain/403_subs.txt

Parameter discovery and gf triage live in parameters.py (Stage 6b).
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from . import runner
from .runner import StageResult, ToolResult

# Bundled Stage 5 wordlist: common web-path baseline merged with a curated
# quick-hit canary list (~300 high-signal misconfig/endpoint paths), deduped.
# Falls back to a system content-discovery wordlist if the bundled file is missing.
_BUNDLED_FFUF_WORDLIST = Path(__file__).parent.parent / "wordlists" / "wordlist.txt"
_DEFAULT_FFUF_FALLBACK = Path("/usr/share/seclists/Discovery/Web-Content/common.txt")
DEFAULT_FFUF_WORDLIST = _BUNDLED_FFUF_WORDLIST if _BUNDLED_FFUF_WORDLIST.exists() else _DEFAULT_FFUF_FALLBACK


# --------------------------------------------------------------- 5 · crawl + archive

def _run_katana(targets_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("katana"):
        return ToolResult(tool="katana", ran=False, error="not installed")
    try:
        proc = subprocess.run(
            ["katana", "-list", str(targets_file), "-silent", "-d", "3", "-fs", "fqdn"],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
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


# ---------------------------------------------------------- content discovery

def _run_ffuf_host(host: str, base_url: str, wordlist: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    json_tmp = outfile.parent / f".ffuf_native_{host}.json"
    try:
        proc = subprocess.run(
            [
                "ffuf", "-u", f"{base_url}/FUZZ", "-w", str(wordlist),
                "-mc", "200,204,301,302,307,401,403",
                "-ac", "-ic", "-s", "-of", "json", "-o", str(json_tmp),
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
        size = r.get("length")
        lines.append(f"/{word} [{status}]" + (f" [size {size}]" if size is not None else ""))

    runner.write_lines(outfile, sorted(set(lines)))
    return ToolResult(tool="ffuf", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines), detail=host)


def _run_ffuf(base_urls: dict[str, str], outdir: Path, wordlist: Path | None, timeout: int, engagement_root: Path) -> list[ToolResult]:
    wl = wordlist or DEFAULT_FFUF_WORDLIST
    if not runner.have("ffuf"):
        return [ToolResult(tool="ffuf", ran=False, error="not installed")]
    if not wl.exists():
        return [ToolResult(tool="ffuf", ran=False, error=f"wordlist not found: {wl}")]

    outdir.mkdir(parents=True, exist_ok=True)
    return [
        _run_ffuf_host(host, base_url, wl, outdir / f"ffuf_{host}.txt", timeout, engagement_root)
        for host, base_url in base_urls.items()
    ]


# ------------------------------------------------------------------- cariddi

def _run_cariddi(targets: list[str], outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("cariddi"):
        return ToolResult(tool="cariddi", ran=False, error="not installed")
    try:
        proc = subprocess.run(
            ["cariddi", "-e", "-err"],
            input="\n".join(targets),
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

def _run_waf_403_split(targets: list[str], outdir: Path, timeout: int, engagement_root: Path) -> list[ToolResult]:
    if not runner.have("httpx"):
        return [ToolResult(tool="httpx-waf", ran=False, error="not installed")]
    try:
        proc = subprocess.run(
            [runner.httpx_bin(), "-cdn", "-sc", "-json", "-silent", "-timeout", "5", "-retries", "0"],
            input="\n".join(targets),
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


# --------------------------------------------------------------- orchestrate

def run_stage5(
    inscope_domain_file: Path,
    engagement_root: Path,
    *,
    timeout: int = 300,
    ffuf_wordlist: Path | None = None,
    extra_ports: str = "",
) -> StageResult:
    loot_dir = engagement_root / "Loot"
    dirbrute_dir = engagement_root / "dirbrute"
    subdomain_dir = engagement_root / "subdomain"
    loot_dir.mkdir(parents=True, exist_ok=True)

    stage = StageResult(stage="Stage 5 — Web/URL Discovery")

    hosts = runner.read_lines(inscope_domain_file)
    if not hosts:
        stage.add(ToolResult(tool="web_discovery", ran=False, error="INSCOPE_domain.txt is empty — nothing to crawl"))
        return stage

    # INSCOPE_domain.txt carries bare hostnames only, no scheme/port — every
    # tool below needs a real reachable base URL, so resolve one per host
    # first (bare host on 80/443, then each --extra-ports port) the same way
    # Stage 9's _resolve_base_url already does, instead of silently defaulting
    # every tool to port 80/443 against a host whose web app actually listens
    # elsewhere (e.g. a dev/test app on a non-standard port).
    base_urls: dict[str, str] = {}
    for host in hosts:
        resolved = runner.resolve_base_url(host, timeout=10, extra_ports=extra_ports)
        if resolved:
            base_urls[host] = resolved
    targets = list(base_urls.values()) or hosts
    targets_file = loot_dir / ".web_targets.txt"
    runner.write_lines(targets_file, targets)

    katana_r = stage.add(_run_katana(targets_file, loot_dir / "katana.txt", timeout, engagement_root))
    gau_r = stage.add(_run_gau(inscope_domain_file, loot_dir / "gau.txt", timeout, engagement_root))

    url_sources = [r.outfile for r in (katana_r, gau_r) if r.outfile]
    urls_file = runner.merge_dedupe(url_sources, loot_dir / "urls.txt")
    stage.outputs["urls"] = urls_file

    for r in _run_ffuf(base_urls, dirbrute_dir, ffuf_wordlist, timeout, engagement_root):
        stage.add(r)

    stage.add(_run_cariddi(targets, loot_dir / "cariddi.txt", timeout, engagement_root))

    for r in _run_waf_403_split(targets, subdomain_dir, timeout, engagement_root):
        stage.add(r)

    targets_file.unlink(missing_ok=True)
    return stage
