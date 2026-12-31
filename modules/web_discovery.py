"""Stage 5 — Web / URL Discovery for UNDERTOW.

Reads only INSCOPE_domain.txt (Stage 3's locked scope gate output).

  katana (active crawl, sole default)        -> Loot/katana.txt
  gau (archive/passive, sole default)        -> Loot/gau.txt
  robots.txt + sitemap.xml harvest (native)  -> Loot/robots_sitemap.txt
  ffuf (content discovery, sole default)      -> dirbrute/ffuf_<host>.txt (one per host)
  cariddi                                    -> Loot/cariddi.txt
  merge + dedupe (katana, gau, robots/sitemap,
  cariddi, ffuf 2xx/3xx hits)                -> Loot/urls.txt
  WAF + 403 detection on in-scope hosts      -> subdomain/nowaf_subs.txt, subdomain/403_subs.txt

Parameter discovery and gf triage live in parameters.py (Stage 6b).

The merge is the load-bearing part for downstream stages: Stage 6b parses
forms/params out of exactly what lands in urls.txt, so every discovery
source above must feed it, not just the crawlers. Before the 2026-12-30 fix,
ffuf could find a live page (carrying a login form or a search box) and
nothing would ever look at it, and cariddi's robots/sitemap crawl ran AFTER
the merge so its often param-bearing URLs (/search?q=...,
/marketing/preview?template=...) never reached parameter discovery. Both
were real coverage holes found against the Northstar testbed: /search and
/admin (whose page carries the staff login form posting to
/admin/login.php) sat in dirbrute output while Stage 6b saw neither.
"""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urljoin, urlsplit

import requests

from . import runner
from .scope import filter_inscope_urls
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


# ------------------------------------- robots.txt + sitemap.xml (native pass)

# Per-host cap on harvested robots/sitemap URLs so a pathological sitemap
# can't flood the pool (urls.txt is a pool, not a request list — the
# per-host fetch budget lives in parameters.select_urls' own cap).
ROBOTS_SITEMAP_CAP = 200
_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)")


def _harvest_robots_sitemap(base_urls: dict[str, str], hosts: list[str],
                            outfile: Path, timeout: int) -> ToolResult:
    """robots.txt + sitemap.xml — the first thing a human recon does on
    every host, kept as a native zero-dependency pass (a couple of GETs per
    host) so it runs even when every crawl tool is missing. Disallow/Allow
    lines and sitemap <loc> entries are exactly the 'hidden but advertised'
    surfaces (admin panels, internal APIs, preview pages) that no page
    links to — robots.txt hands over paths the app would rather search
    engines not see. Every harvested URL is scope-checked before it can
    enter the pool: robots/sitemap content is attacker-influenceable in
    principle and must never widen scope."""
    if not base_urls:
        return ToolResult(tool="robots-sitemap", ran=False, error="no reachable base URL")
    session = runner.http_session()
    harvested: list[str] = []

    def fetch_text(url: str) -> str | None:
        try:
            resp = session.get(url, timeout=min(timeout, 30), verify=False)
        except requests.RequestException:
            return None
        if resp.status_code == 200 and len(resp.text) < 2_000_000:
            return resp.text
        return None

    for base in base_urls.values():
        base = base.rstrip("/")
        found: set[str] = set()
        sitemaps: list[str] = []
        text = fetch_text(base + "/robots.txt")
        if text:
            for line in text.splitlines():
                line = line.strip()
                low = line.lower()
                if low.startswith(("disallow:", "allow:")):
                    path = line.partition(":")[2].strip()
                    # wildcards are robots.txt match syntax, not a literal path
                    if path and "*" not in path:
                        found.add(urljoin(base, path))
                elif low.startswith("sitemap:"):
                    sm = line.partition(":")[2].strip()
                    if sm:
                        sitemaps.append(sm)
        sitemaps.append(base + "/sitemap.xml")

        seen: set[str] = set()
        while sitemaps and len(found) < ROBOTS_SITEMAP_CAP:
            sm = sitemaps.pop(0)
            if sm in seen:
                continue
            seen.add(sm)
            body = fetch_text(sm)
            if not body:
                continue
            locs = _LOC_RE.findall(body)
            if "<sitemapindex" in body.lower() or "<sitemap>" in body.lower():
                sitemaps.extend(locs)  # sitemap index: fetch the child maps too
            else:
                found.update(locs)
        harvested.extend(found)

    urls = sorted(set(harvested))
    urls = filter_inscope_urls(urls, hosts)
    runner.write_lines(outfile, urls)
    return ToolResult(tool="robots-sitemap", ran=True, outfile=outfile, lines=len(urls))


# ------------------------------------------------------- ffuf hits -> URL pool

# ffuf report line: "/path [status] [size N]"
_FFUF_LINE_RE = re.compile(r"^(/\S*) \[(\d{3})\]")


def _ffuf_live_urls(dirbrute_dir: Path, base_urls: dict[str, str]) -> list[str]:
    """Absolute URLs for ffuf's 2xx/3xx hits, so content-discovery findings
    — often the ONLY source for unlinked pages — enter the merged URL pool
    Stage 6b parses for forms/params. 401/403 hits stay out (auth-gated
    content; the WAF/403 split owns those), and the per-tool
    dirbrute/ffuf_<host>.txt files stay the canonical Rule-1 home of the
    full result set; this is a read-back, not a second file."""
    out: list[str] = []
    if not dirbrute_dir.is_dir():
        return out
    for f in sorted(dirbrute_dir.glob("ffuf_*.txt")):
        base = base_urls.get(f.stem.removeprefix("ffuf_"))
        if not base:
            continue
        for line in runner.read_lines(f):
            m = _FFUF_LINE_RE.match(line)
            if m and m.group(2)[0] in ("2", "3"):
                out.append(base.rstrip("/") + m.group(1))
    return out


def _filter_live_pool(urls: list[str], base_urls: dict[str, str], hosts: list[str]) -> list[str]:
    """Keep only in-scope http(s) URLs whose (host, port) we actually found
    reachable in this stage. `gau`/passive archives return years of URLs for
    a hostname across ports/endpoints never confirmed alive — and for a
    bare-IP target like a local test app, 100k+ lines of public-archive
    noise that merely mention the IP. All of it used to land raw in urls.txt
    (merge_dedupe applies no filter at all) and swamp Stage 6b's parameter
    collection and the verify/ candidate pools; the scope check alone never
    caught it because it is host-based, not port-based.

    Port rule matches how resolve_base_url() searched: a host that answered
    on a standard port keeps both standard ports (one may redirect to the
    other); a host that only answered on a non-standard `--extra-ports` port
    had 80/443 already tried and fail, so it keeps only that confirmed port.
    A host with no resolved base falls back to standard ports only (that is
    all the bare-host tool targets use)."""
    allowed: dict[str, set[int]] = {}
    for host, base in base_urls.items():
        parts = urlsplit(base)
        port = parts.port or (443 if parts.scheme == "https" else 80)
        allowed[host.lower().rstrip(".")] = {80, 443} if port in (80, 443) else {port}
    for host in hosts:
        allowed.setdefault(host.lower().rstrip("."), {80, 443})
    kept = []
    for url in filter_inscope_urls(urls, hosts):
        try:
            parts = urlsplit(url)
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError:
            continue
        host = (parts.hostname or "").lower().rstrip(".")
        if port in allowed.get(host, {80, 443}):
            kept.append(url)
    return kept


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

    # robots/sitemap, cariddi and ffuf all run BEFORE the merge — their hits
    # are discovery sources like the crawlers' are, and Stage 6b only ever
    # parses what urls.txt holds. (Cariddi used to run after the merge,
    # which silently threw away its robots/sitemap-harvested, often
    # param-bearing URLs; ffuf hits never reached the pool at all.)
    robots_r = stage.add(
        _harvest_robots_sitemap(base_urls, hosts, loot_dir / "robots_sitemap.txt", timeout))
    cariddi_r = stage.add(_run_cariddi(targets, loot_dir / "cariddi.txt", timeout, engagement_root))
    for r in _run_ffuf(base_urls, dirbrute_dir, ffuf_wordlist, timeout, engagement_root):
        stage.add(r)

    url_sources = [r.outfile for r in (katana_r, gau_r, cariddi_r, robots_r) if r.outfile]
    ffuf_extra = _ffuf_live_urls(dirbrute_dir, base_urls)
    urls_file = runner.merge_dedupe(url_sources, loot_dir / "urls.txt", extra_lines=ffuf_extra)
    # The merge is raw tool union (Rule-1 raw per-tool files stay untouched
    # above) -- the pool it produces must still be URL-valid, in scope, and
    # on a (host, port) actually confirmed reachable, or archive noise floods
    # every downstream consumer (Stage 6b params, gf triage, verify/).
    live_urls = _filter_live_pool(runner.read_lines(urls_file), base_urls, hosts)
    runner.write_lines(urls_file, live_urls)
    stage.outputs["urls"] = urls_file

    for r in _run_waf_403_split(targets, subdomain_dir, timeout, engagement_root):
        stage.add(r)

    targets_file.unlink(missing_ok=True)
    return stage
