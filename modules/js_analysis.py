"""Stage 6 — JS Analysis for UNDERTOW (JSRecon methodology).

Reads only INSCOPE_domain.txt (Stage 3's locked scope gate output).

  katana -d 5 -jc | filter .js$     -> JS/js_active.txt
  gau | filter .js$ (archived JS)   -> JS/js_passive.txt
  merge + dedupe                   -> JS/all_js.txt
  httpx -mc 200 (drop dead links)  -> JS/js_live.txt
  jsleak -s -l                     -> JS/jsleak.txt (secretFinder + linkFinder,
                                       no -k: it requests off-scope links; one tool — replaces
                                       standalone SecretFinder/LinkFinder/gf)
  client-side signal scan (native) -> JS/client_side_signals.txt (postMessage
                                       handlers + localStorage/sessionStorage
                                       token usage, knowledge.CLIENT_SIDE_JS_PATTERNS
                                       — feeds the report's Attack Surface Map tab,
                                       capped at 200 live JS URLs)
  source-map recovery (automatic)   -> JS/sourcemaps.txt + JS/recovered_src/
                                       (any `.js.map`/`sourceMappingURL` found
                                       is parsed for sourcesContent — often a
                                       full readable pre-minification source
                                       dump that was never meant to ship)
  js-beautify fallback (automatic) -> JS/beautified/ (only for live JS that
                                       had no recoverable map — improves
                                       jsleak/semgrep's hit rate on minified
                                       one-line bundles)
  trufflehog filesystem scan        -> JS/trufflehog.txt (verifies a leaked key
                                       found by jsleak is actually still *live*;
                                       also scans recovered_src/ + beautified/)
  semgrep --config auto --verbose  -> JS/semgrep.txt (opt-in --js-semgrep —
                                       still a weak fit for minified
                                       black-box JS, so it's additive
                                       and gated, never a default/load-bearing
                                       source the way jsleak is)
  nuclei credential-disclosure      -> JS/nuclei_js.txt (opt-in --vuln-scan,
  templates                           same gate as Stage 9, never default)

Before any of the above touch the network: all_js.txt (the merged crawl+
archive list that httpx/jsleak/trufflehog/semgrep actually scan) has known
vendor/CDN library JS filtered out — jquery, bootstrap, react, lodash, GA/GTM,
etc. are never going to leak an app secret and just waste scan time/requests.
Each tool's own raw output (js_active.txt/js_passive.txt) is left unfiltered
so Rule 1 fidelity (one file = exactly what that tool found) still holds.

Dropped: standalone SecretFinder/LinkFinder/gf aws-keys/github/redirect (all
covered by jsleak), LazyEgg (GUI-only, not automatable).
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urljoin

import requests

from . import jsleak_parse, knowledge, runner
from .runner import StageResult, ToolResult
from .scope import filter_inscope_urls

JS_SUFFIX_RE = re.compile(r"\.js(\?|#|$)", re.IGNORECASE)

# Common vendor/CDN library filenames + hosts. These are never going to leak
# an app-specific secret and just cost download/scan time across every tool
# downstream of all_js.txt — filtered once, here, rather than in each tool.
VENDOR_LIB_NAME_RE = re.compile(
    r"(^|/)(jquery|bootstrap|popper|react(-dom)?|vue(\.?js)?|angular|lodash|underscore|"
    r"moment|d3|chart(\.?js)?|fontawesome|font-awesome|slick|swiper|polyfill|modernizr|"
    r"axios|select2|datatables|owl\.carousel|aos|gsap|three(\.min)?|highcharts|plotly|"
    r"dompurify|crypto-js|sweetalert2?|toastr|tether|respond|html5shiv|webfont|"
    r"swagger-ui(-bundle|-standalone-preset|-es-bundle(-core)?)?|analytics|gtag|googletagmanager|hotjar|clarity|recaptcha|stripe|braintree)"
    r"[-.\d]*\.(min\.)?js(\?|#|$)",
    re.IGNORECASE,
)
VENDOR_LIB_HOST_RE = re.compile(
    r"(^|\.)(cdnjs\.cloudflare\.com|cdn\.jsdelivr\.net|unpkg\.com|code\.jquery\.com|"
    r"stackpath\.bootstrapcdn\.com|ajax\.googleapis\.com|www\.googletagmanager\.com|"
    r"www\.google-analytics\.com|connect\.facebook\.net|static\.hotjar\.com)",
    re.IGNORECASE,
)


def _filter_js(urls: list[str]) -> list[str]:
    return sorted({u for u in urls if JS_SUFFIX_RE.search(u)})


def _is_vendor_lib(url: str) -> bool:
    host = _host_of(url)
    return bool(VENDOR_LIB_HOST_RE.search(host) or VENDOR_LIB_NAME_RE.search(url))


def _strip_vendor_libs(urls: list[str]) -> list[str]:
    return sorted(u for u in urls if not _is_vendor_lib(u))


# --------------------------------------------------------------- crawl + archive

def _run_katana_js(targets_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("katana"):
        return ToolResult(tool="katana-js", ran=False, error="not installed")
    try:
        proc = subprocess.run(
            ["katana", "-list", str(targets_file), "-silent", "-d", "5", "-jc", "-fs", "fqdn"],
            capture_output=True,
            text=True,
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool="katana-js", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    js_urls = _filter_js(proc.stdout.splitlines())
    runner.write_lines(outfile, js_urls)
    return ToolResult(tool="katana-js", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(js_urls))


def _run_gau_js(inscope_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("gau"):
        return ToolResult(tool="gau-js", ran=False, error="not installed")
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
        return ToolResult(tool="gau-js", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    js_urls = _filter_js(proc.stdout.splitlines())
    runner.write_lines(outfile, js_urls)
    return ToolResult(tool="gau-js", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(js_urls))


# ----------------------------------------------------------------------- alive

def _run_httpx_live(all_js_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("httpx"):
        return ToolResult(tool="httpx-js", ran=False, error="not installed")
    urls = runner.read_lines(all_js_file)
    if not urls:
        return ToolResult(tool="httpx-js", ran=False, error="all_js.txt is empty, nothing to probe")
    try:
        proc = subprocess.run(
            [runner.httpx_bin(), "-mc", "200", "-json", "-silent", "-timeout", "5", "-retries", "0", "-threads", "100"],
            input="\n".join(urls),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool="httpx-js", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    lines = []
    for line in proc.stdout.splitlines():
        try:
            data = json.loads(line)
        except ValueError:
            continue
        url = data.get("url", "")
        status = data.get("status_code", "")
        if url:
            lines.append(f"{url} [{status}]")

    runner.write_lines(outfile, sorted(set(lines)))
    return ToolResult(tool="httpx-js", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


def _live_urls(js_live_file: Path) -> list[str]:
    urls = []
    for line in runner.read_lines(js_live_file):
        urls.append(line.split(" [", 1)[0].strip())
    return urls


# -------------------------------------------------------------- outdated libraries

FILENAME_VERSION_RE = re.compile(r"(?<!\d)(\d+)[._-](\d+)[._-](\d+)(?!\d)")


def library_version(url: str, content: str) -> tuple[str, str] | None:
    """(library, version) for an outdated or unsupported library, else None.
    The file's own banner wins over a version in its name."""
    name = url.split("?", 1)[0].rsplit("/", 1)[-1].lower()
    for label, url_re, banner_re, fixed, _ in knowledge.JS_LIBRARIES:
        banner = re.search(banner_re, content[:4000] if label != "Lodash" else content)
        if not re.search(url_re, name):
            continue
        if banner:
            version = banner.group(1)
        else:
            in_name = FILENAME_VERSION_RE.search(name)
            if not in_name:
                continue
            version = ".".join(in_name.groups())
        if fixed is None or tuple(int(x) for x in version.split(".")) < fixed:
            return label, version
    return None


def _check_libraries(urls: list[str], outfile: Path, timeout: int) -> ToolResult:
    """Reads the unfiltered crawl/archive lists, since vendor libraries are
    dropped from all_js.txt. Only files the target still serves are reported."""
    patterns = [url_re for _, url_re, _, _, _ in knowledge.JS_LIBRARIES]
    lines = []
    for url in urls:
        name = url.split("?", 1)[0].rsplit("/", 1)[-1].lower()
        if not any(re.search(p, name) for p in patterns):
            continue
        resp = _get(url, timeout)
        if resp is None:
            continue
        hit = library_version(url, resp.text)
        if hit:
            lines.append(f"{hit[0]} {hit[1]} {url}")
    runner.write_lines(outfile, sorted(set(lines)))
    return ToolResult(tool="js-libraries", ran=True, returncode=0, outfile=outfile, lines=len(set(lines)))


# ---------------------------------------------------------- source maps / minified

SOURCEMAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=(\S+)")
MINIFIED_HINT_RE = re.compile(r"\.min\.js(\?|#|$)", re.IGNORECASE)


def _looks_minified(content: str) -> bool:
    """Heuristic: minified JS is almost always one (or a handful of) very long
    lines rather than normally-wrapped source."""
    lines = [ln for ln in content.splitlines() if ln.strip()]
    if not lines:
        return False
    return max(len(ln) for ln in lines) > 500 or len(lines) <= 3


def _get(url: str, timeout: int) -> requests.Response | None:
    """GET without following redirects, which could leave scope. None unless 200."""
    try:
        resp = requests.get(url, timeout=min(timeout, 15), allow_redirects=False)
    except requests.RequestException:
        return None
    return resp if resp.status_code == 200 else None


def _write_recovered(dest_base: Path, src_path: str, content: str) -> bool:
    """Write one source-map entry under dest_base. Both arguments come from the
    target, so the path is rebuilt without "." or ".." and then checked."""
    safe = re.sub(r"[^a-zA-Z0-9_./-]", "_", src_path)
    parts = [p[-100:] for p in safe.split("/") if p not in ("", ".", "..")]
    if not parts:
        return False
    dest = dest_base.joinpath(*parts)
    try:
        if not dest.resolve().is_relative_to(dest_base.resolve()):
            return False
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, errors="replace")
    except (OSError, ValueError):
        return False
    return True


def _recover_sourcemaps(js_live_file: Path, outdir: Path, timeout: int, inscope_hosts: list[str]) -> tuple[ToolResult, dict]:
    """For each live JS URL, look for a companion source map — either via its
    `//# sourceMappingURL=` comment or the `<file>.js.map` convention — and if
    found, recover the *original* (pre-minification) source tree from the
    map's `sourcesContent`. This is often a full, readable source dump of
    code that was never meant to be exposed.

    Returns (ToolResult for JS/sourcemaps.txt, {js_url: recovered_dir_path}).
    """
    urls = _live_urls(js_live_file)
    if not urls:
        return ToolResult(tool="sourcemap-recovery", ran=False, error="js_live.txt is empty"), {}

    recovered_root = outdir / "recovered_src"
    summary: list[str] = []
    recovered_dirs: dict[str, str] = {}

    for url in urls:
        candidates = []
        resp = _get(url, timeout)
        if resp is not None:
            m = SOURCEMAP_COMMENT_RE.search(resp.text[-2000:])
            if m and not m.group(1).strip().startswith("data:"):
                try:
                    candidates.append(urljoin(url, m.group(1).strip()))
                except ValueError:
                    pass
        candidates.append(url + ".map")  # conventional fallback
        if url.lower().endswith(".min.js"):
            candidates.append(url[: -len(".min.js")] + ".min.map")  # e.g. jquery-3.7.1.min.map

        for map_url in candidates:
            if not filter_inscope_urls([map_url], inscope_hosts):
                continue
            mresp = _get(map_url, timeout)
            if mresp is None:
                continue
            try:
                data = mresp.json()
            except (ValueError, RecursionError):
                continue
            if not isinstance(data, dict):
                continue

            sources = data.get("sources")
            contents = data.get("sourcesContent")
            if not isinstance(sources, list) or not isinstance(contents, list) or not sources or not contents:
                continue

            js_hash = hashlib.sha1(url.encode()).hexdigest()[:10]
            dest_base = recovered_root / js_hash
            recovered = sum(
                _write_recovered(dest_base, src_path, src_content)
                for src_path, src_content in zip(sources, contents)
                if isinstance(src_path, str) and isinstance(src_content, str) and src_content
            )

            if recovered:
                summary.append(f"{url} -> map at {map_url}, recovered {recovered} source file(s) -> {dest_base}")
                recovered_dirs[url] = str(dest_base)
            break  # stop trying further candidates once one map resolves

    outfile = outdir / "sourcemaps.txt"
    runner.write_lines(outfile, summary)
    result = ToolResult(
        tool="sourcemap-recovery", ran=True, returncode=0,
        outfile=outfile, lines=len(summary),
    )
    return result, recovered_dirs


def _beautify_minified(js_live_file: Path, already_recovered: dict, outdir: Path, timeout: int, engagement_root: Path) -> ToolResult:
    """js-beautify fallback for minified JS that had no recoverable source map —
    improves jsleak/semgrep's hit rate on code that's otherwise one giant line.
    """
    if not runner.have("js-beautify"):
        return ToolResult(tool="js-beautify", ran=False, error="not installed")
    urls = [u for u in _live_urls(js_live_file) if u not in already_recovered]
    if not urls:
        return ToolResult(tool="js-beautify", ran=False, error="nothing left to beautify (all mapped or empty)")

    beaut_dir = outdir / "beautified"
    produced = 0
    for url in urls:
        resp = _get(url, timeout)
        if resp is None or not _looks_minified(resp.text):
            continue

        beaut_dir.mkdir(parents=True, exist_ok=True)
        name = hashlib.sha1(url.encode()).hexdigest()[:16]
        raw_path = beaut_dir / f".raw_{name}.js"
        out_path = beaut_dir / f"{name}.js"
        raw_path.write_text(resp.text, errors="replace")
        try:
            beaut_proc = subprocess.run(
                ["js-beautify", "-o", str(out_path), str(raw_path)],
                capture_output=True, text=True, timeout=30,
            )
            runner.save_raw(engagement_root, f"js-beautify_{name}.txt", beaut_proc.stdout, beaut_proc.stderr)
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, f"js-beautify_{name}.txt", exc.stdout or "", exc.stderr or "")
            continue
        finally:
            raw_path.unlink(missing_ok=True)
        if out_path.exists():
            produced += 1

    if not produced:
        return ToolResult(tool="js-beautify", ran=True, returncode=0, lines=0)
    return ToolResult(tool="js-beautify", ran=True, returncode=0, outfile=beaut_dir, lines=produced)


# ------------------------------------------------- client-side signal scan

def _scan_client_side_js(js_live_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    """Native content scan (no external tool) over every live JS URL for the
    Attack Surface Map's Client-Side section: postMessage handlers (and
    whether they check event.origin before acting — can't fully resolve a
    regex, flagged for manual review either way) and token values kept in
    localStorage/sessionStorage (readable by any same-origin XSS, raising
    the stakes of such a finding). Capped at 200 URLs — this is a cheap
    regex pass per body, not a tool with its own budget to isolate like
    jsleak's per-host split, so one generous global cap is enough."""
    urls = _live_urls(js_live_file)[:200]
    if not urls:
        return ToolResult(tool="client-side-js-scan", ran=False, error="js_live.txt is empty, nothing to scan")

    session = runner.http_session()
    findings: dict[str, set[str]] = {}
    scanned = 0
    for url in urls:
        try:
            resp = session.get(url, timeout=8)
            resp.raise_for_status()
        except Exception:
            continue
        scanned += 1
        text = resp.text
        for label, rx in knowledge.CLIENT_SIDE_JS_PATTERNS.items():
            if rx.search(text):
                findings.setdefault(label, set()).add(url)

    if scanned == 0:
        return ToolResult(tool="client-side-js-scan", ran=True, error="no live JS URL could be fetched")

    lines = []
    for label in sorted(findings):
        for url in sorted(findings[label]):
            lines.append(f"{label}: {url}")
    runner.write_lines(outfile, lines)
    return ToolResult(tool="client-side-js-scan", ran=True, outfile=outfile, lines=len(lines))


# ---------------------------------------------------------------------- jsleak

def _host_of(url: str) -> str:
    return url.split("://", 1)[-1].split("/", 1)[0]


def _run_jsleak(js_live_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    """Runs jsleak per in-scope host rather than over the whole js_live.txt in
    one call. jsleak has no internal per-request timeout, and -l (linkFinder)
    can chase slow/unresponsive endpoints on one host (e.g. a VPN/Citrix
    gateway) indefinitely — isolating by host means one bad host times out on
    its own slice of the budget instead of silently losing every other host's
    results too.
    """
    if not runner.have("jsleak"):
        return ToolResult(tool="jsleak", ran=False, error="not installed")
    urls = _live_urls(js_live_file)
    if not urls:
        return ToolResult(tool="jsleak", ran=False, error="js_live.txt is empty, nothing to scan")

    by_host: dict[str, list[str]] = {}
    for url in urls:
        by_host.setdefault(_host_of(url), []).append(url)

    per_host_timeout = max(15, timeout // max(len(by_host), 1))
    patterns = jsleak_parse.write_pattern_file(outfile.parent / ".jsleak_patterns.yaml")
    all_lines: list[str] = []
    errors: list[str] = []
    for host, host_urls in sorted(by_host.items()):
        try:
            proc = subprocess.run(
                ["jsleak", "-s", "-l", "-t", str(patterns)],
                input="\n".join(host_urls),
                capture_output=True,
                text=True,
                timeout=per_host_timeout,
            )
            runner.save_raw(engagement_root, f"jsleak_{host}.txt", proc.stdout, proc.stderr)
            all_lines.extend(ln.rstrip() for ln in proc.stdout.splitlines() if ln.strip())
            if proc.returncode != 0:
                errors.append(f"{host} (exit {proc.returncode}, see RAW)")
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, f"jsleak_{host}.txt", exc.stdout or "", exc.stderr or "")
            errors.append(f"{host} (timeout after {per_host_timeout}s)")

    runner.write_lines(outfile, all_lines)
    error = f"{len(errors)} host(s) incomplete: {', '.join(errors)}" if errors else None
    return ToolResult(tool="jsleak", ran=True, returncode=0, outfile=outfile, lines=len(all_lines), error=error)


# ------------------------------------------------------------------ trufflehog

def _download_js(urls: list[str], dest_dir: Path, timeout: int) -> dict:
    """Best-effort download of each live JS file for trufflehog's filesystem
    scan (it scans local files, not URLs). Returns {local_path: source_url}.
    """
    mapping = {}
    for url in urls:
        name = hashlib.sha1(url.encode()).hexdigest()[:16] + ".js"
        local_path = dest_dir / name
        resp = _get(url, timeout)
        if resp is not None:
            local_path.write_bytes(resp.content)
            mapping[str(local_path)] = url
    return mapping


def _run_trufflehog(js_live_file: Path, outfile: Path, timeout: int, engagement_root: Path, extra_scan_dirs: list[Path] | None = None) -> ToolResult:
    if not runner.have("trufflehog"):
        return ToolResult(tool="trufflehog", ran=False, error="not installed")
    urls = _live_urls(js_live_file)
    if not urls:
        return ToolResult(tool="trufflehog", ran=False, error="js_live.txt is empty, nothing to scan")

    with tempfile.TemporaryDirectory(prefix="undertow_js_") as tmp:
        tmp_dir = Path(tmp)
        url_map = _download_js(urls, tmp_dir, timeout)
        if not url_map:
            return ToolResult(tool="trufflehog", ran=True, error="could not download any live JS files to scan")

        scan_paths = [str(tmp_dir)] + [str(d) for d in (extra_scan_dirs or []) if d.exists()]
        try:
            proc = subprocess.run(
                ["trufflehog", "filesystem", "-j", *scan_paths],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
            return ToolResult(tool="trufflehog", ran=True, error=f"timeout after {timeout}s")

        runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
        lines = []
        for line in proc.stdout.splitlines():
            try:
                data = json.loads(line)
            except ValueError:
                continue
            detector = data.get("DetectorName", "unknown")
            verified = data.get("Verified", False)
            local_file = (
                data.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {}).get("file", "")
            )
            source_url = url_map.get(local_file, local_file)
            status = "VERIFIED LIVE" if verified else "unverified"
            lines.append(f"{source_url} : {detector} ({status})")

        runner.write_lines(outfile, sorted(set(lines)))
        return ToolResult(tool="trufflehog", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


# ---------------------------------------------------------- semgrep (opt-in only)

def _run_semgrep(js_live_file: Path, outfile: Path, timeout: int, engagement_root: Path, extra_scan_dirs: list[Path] | None = None) -> ToolResult:
    """Opt-in (--js-semgrep). A weak fit for raw minified JS (semgrep's value
    is AST pattern matching against readable source), but recovered source-map
    output / js-beautify'd copies in
    extra_scan_dirs give it something much closer to real source to work with.
    Still additive and gated, never a default/load-bearing source like jsleak.
    """
    if not runner.have("semgrep"):
        return ToolResult(tool="semgrep", ran=False, error="not installed")
    urls = _live_urls(js_live_file)
    if not urls:
        return ToolResult(tool="semgrep", ran=False, error="js_live.txt is empty, nothing to scan")

    with tempfile.TemporaryDirectory(prefix="undertow_js_semgrep_") as tmp:
        tmp_dir = Path(tmp)
        url_map = _download_js(urls, tmp_dir, timeout)
        if not url_map:
            return ToolResult(tool="semgrep", ran=True, error="could not download any live JS files to scan")

        scan_paths = [str(tmp_dir)] + [str(d) for d in (extra_scan_dirs or []) if d.exists()]
        try:
            # `--config auto` pulls rules from Semgrep's registry, which
            # requires its metrics channel (pseudonymous usage telemetry only
            # — no scanned JS content goes with it). Forcing metrics off here
            # broke `--config auto` outright; leave it at semgrep's own
            # default ('auto': on only because --config auto needs it).
            proc = subprocess.run(
                ["semgrep", "scan", "--config", "auto", "--verbose", *scan_paths],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
            return ToolResult(tool="semgrep", ran=True, error=f"timeout after {timeout}s")

        runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
        output = proc.stdout or proc.stderr or ""
        for local_path, source_url in url_map.items():
            output = output.replace(local_path, source_url)

        # semgrep exits 0 (no findings) or 1 (findings present) on a normal
        # run — anything else is a fatal config/invocation error, not results.
        if proc.returncode not in (0, 1):
            return ToolResult(
                tool="semgrep", ran=True, returncode=proc.returncode,
                error=output.strip().splitlines()[-1][:200] if output.strip() else f"exit {proc.returncode}",
            )

        outfile.write_text(output)
        finding_lines = len([ln for ln in output.splitlines() if ln.strip()])
        return ToolResult(tool="semgrep", ran=True, returncode=proc.returncode, outfile=outfile, lines=finding_lines)


# --------------------------------------------------------- nuclei (opt-in only)

def _run_nuclei_creds(js_live_file: Path, outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("nuclei"):
        return ToolResult(tool="nuclei-js", ran=False, error="not installed")
    urls = _live_urls(js_live_file)
    if not urls:
        return ToolResult(tool="nuclei-js", ran=False, error="js_live.txt is empty, nothing to scan")
    try:
        proc = subprocess.run(
            ["nuclei", "-l", "-", "-tags", "token,creds,apikey,exposure", "-silent"],
            input="\n".join(urls),
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool="nuclei-js", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    lines = [ln.rstrip() for ln in proc.stdout.splitlines() if ln.strip()]
    runner.write_lines(outfile, lines)
    return ToolResult(tool="nuclei-js", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


# --------------------------------------------------------------- orchestrate

def run_stage6(
    inscope_domain_file: Path,
    engagement_root: Path,
    *,
    timeout: int = 300,
    vuln_scan: bool = False,
    js_semgrep: bool = False,
    extra_ports: str = "",
) -> StageResult:
    outdir = engagement_root / "JS"
    outdir.mkdir(parents=True, exist_ok=True)

    stage = StageResult(stage="Stage 6 — JS Analysis")

    hosts = runner.read_lines(inscope_domain_file)
    if not hosts:
        stage.add(ToolResult(tool="js_analysis", ran=False, error="INSCOPE_domain.txt is empty — nothing to crawl"))
        return stage

    # Same bare-host-has-no-port problem as Stage 5 — resolve a real base URL
    # per host (including --extra-ports) before handing targets to katana-js,
    # so a non-standard-port app's JS is actually reachable for the crawl.
    base_urls = [u for h in hosts if (u := runner.resolve_base_url(h, timeout=10, extra_ports=extra_ports))]
    targets = base_urls or hosts
    targets_file = outdir / ".web_targets.txt"
    runner.write_lines(targets_file, targets)

    active_r = stage.add(_run_katana_js(targets_file, outdir / "js_active.txt", timeout, engagement_root))
    passive_r = stage.add(_run_gau_js(inscope_domain_file, outdir / "js_passive.txt", timeout, engagement_root))
    targets_file.unlink(missing_ok=True)

    # Each tool's own file above stays raw/unfiltered (Rule 1 fidelity). The
    # merge that everything downstream actually scans drops known vendor/CDN
    # libraries — they're never going to leak an app secret.
    raw_urls = set()
    for r in (active_r, passive_r):
        if r.outfile:
            raw_urls.update(runner.read_lines(r.outfile))
    stage.add(_check_libraries(filter_inscope_urls(list(raw_urls), hosts), outdir / "js_libraries.txt", timeout))
    all_js = outdir / "all_js.txt"
    runner.write_lines(all_js, filter_inscope_urls(_strip_vendor_libs(list(raw_urls)), hosts))
    stage.outputs["all_js"] = all_js

    live_r = stage.add(_run_httpx_live(all_js, outdir / "js_live.txt", timeout, engagement_root))
    if not live_r.outfile:
        return stage
    stage.outputs["js_live"] = live_r.outfile

    stage.add(_run_jsleak(live_r.outfile, outdir / "jsleak.txt", timeout, engagement_root))
    client_side_r = stage.add(_scan_client_side_js(live_r.outfile, outdir / "client_side_signals.txt", timeout, engagement_root))
    if client_side_r.outfile:
        stage.outputs["client_side_signals"] = client_side_r.outfile

    # Automatic .map / minified handling: recover original source from any
    # source map we can find, then js-beautify whatever's left unmapped —
    # both feed into trufflehog/semgrep below as extra scan directories.
    sourcemap_r, recovered_dirs = _recover_sourcemaps(live_r.outfile, outdir, timeout, hosts)
    stage.add(sourcemap_r)
    beautify_r = stage.add(_beautify_minified(live_r.outfile, recovered_dirs, outdir, timeout, engagement_root))

    extra_scan_dirs = []
    if recovered_dirs:
        extra_scan_dirs.append(outdir / "recovered_src")
    if beautify_r.outfile:
        extra_scan_dirs.append(outdir / "beautified")

    stage.add(_run_trufflehog(live_r.outfile, outdir / "trufflehog.txt", timeout, engagement_root, extra_scan_dirs=extra_scan_dirs))

    if js_semgrep:
        stage.add(_run_semgrep(live_r.outfile, outdir / "semgrep.txt", timeout, engagement_root, extra_scan_dirs=extra_scan_dirs))

    if vuln_scan:
        stage.add(_run_nuclei_creds(live_r.outfile, outdir / "nuclei_js.txt", timeout, engagement_root))

    return stage
