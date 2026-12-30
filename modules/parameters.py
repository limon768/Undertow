"""Stage 6b — Parameter Discovery for UNDERTOW.

Runs after JS analysis so it can use what the JavaScript gives away. Reads only
INSCOPE_domain.txt and files earlier stages produced from it.

  collect  URL query strings, HTML forms, JavaScript,
           OpenAPI/Swagger schemas                  -> Loot/params.txt
  trim     static files / duplicates / logout-style URLs out, capped per host
  brute    arjun, in small batches                   -> Loot/arjun.txt
  triage   gf over URLs + discovered parameters      -> Loot/vuln_candidates/

gf output stays a manual-verification checklist (absolute rule 5).
"""
from __future__ import annotations

import json
import re
import subprocess
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from . import runner
from .js_analysis import _get, _live_urls
from .runner import StageResult, ToolResult
from .scope import filter_inscope_urls

GF_CATEGORIES = ("sqli", "xss", "lfi", "ssrf", "redirect", "idor", "rce", "ssti", "debug_logic")
COMMON_PARAMS = Path(__file__).parent.parent / "wordlists" / "params.txt"

# Bounded per-host request budget for collect()'s form-parse GETs and
# arjun's brute force together. Raised 50 -> 100 on 2026-12-30: with
# ffuf/robots/sitemap/cariddi all feeding the merged URL pool now, a
# 50-per-host cap ranked alphabetically started cutting exactly the
# discovered-but-unlinked pages the wider pool exists to surface
# (Northstar testbed: /search and /track landed right on the cap boundary).
URL_CAP_PER_HOST = 100
BATCH_SIZE = 10

STATIC_RE = re.compile(
    r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|avif|bmp|woff2?|ttf|eot|otf|mp[34]|webm|avi|mov|"
    r"pdf|docx?|xlsx?|pptx?|zip|gz|tgz|rar|7z|txt|xml)$", re.IGNORECASE)
DYNAMIC_RE = re.compile(r"\.(php|aspx?|ashx|asmx|jsp|jspx|do|action|cgi|pl|cfm)$", re.IGNORECASE)
# Requesting these with guessed parameters could log someone out or change data.
RISKY_PATH_RE = re.compile(r"log-?out|sign-?out|delete|remove|destroy|unsubscribe|deactivate", re.IGNORECASE)
NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\[\]-]{0,39}$")

JS_PATTERNS = (
    re.compile(r"""["'`][^"'`\s]*?[?&]([A-Za-z_][\w\[\]-]{0,39})="""),             # "/x?name="
    re.compile(r"""["'`]&([A-Za-z_][\w\[\]-]{0,39})="""),                          # "&name="
    re.compile(r"""(?:searchParams|URLSearchParams\([^)]*\)|[Ff]ormData|[Pp]arams)\.(?:get|getAll|set|append|has)\(\s*["'`]([^"'`]{1,40})["'`]"""),
    re.compile(r"""\breq(?:uest)?\.(?:query|body|params)\.([A-Za-z_]\w{0,39})"""),  # server code in source maps
)
JS_OBJECT_RE = re.compile(r"""\b(?:params|data|query)\s*:\s*\{([^{}]{1,400})\}""")
JS_KEY_RE = re.compile(r"""(?:^|,)\s*["']?([A-Za-z_]\w{0,39})["']?\s*(?=[:,]|$)""")

# The app's own OpenAPI/Swagger schema, already crawled as a plain URL by
# Stage 5, is a first-class parameter source: real API recon always reads
# it, and on real engagements it routinely lists endpoints nothing else
# links to (Northstar testbed: /api/v1/search?q= exists ONLY here — not in
# any crawl, wordlist, sitemap or robots.txt).
OPENAPI_NAME_RE = re.compile(r"(openapi|swagger)\.json?$", re.IGNORECASE)
OPENAPI_PATH_CAP = 150  # bound pathological specs


def _openapi_query_names(op: dict) -> list[str]:
    names = []
    for p in op.get("parameters") or []:
        if isinstance(p, dict) and p.get("in") == "query" and p.get("name"):
            names.append(str(p["name"]))
    return names


class _Page(HTMLParser):
    """Form actions, their field names, and links."""

    def __init__(self) -> None:
        super().__init__()
        self.forms: list[tuple[str, str, list[str]]] = []  # action, method, names
        self.loose: list[str] = []  # fields outside any form
        self.links: list[str] = []
        self._form: list | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "form":
            self._close()
            self._form = [a.get("action", ""), (a.get("method") or "get").upper(), []]
        elif tag in ("input", "select", "textarea", "button") and a.get("name"):
            (self._form[2] if self._form else self.loose).append(a["name"])
        elif tag == "a" and a.get("href"):
            self.links.append(a["href"])

    def handle_endtag(self, tag):
        if tag == "form":
            self._close()

    def _close(self):
        if self._form:
            self.forms.append(tuple(self._form))
            self._form = None

    def close(self):
        super().close()
        self._close()


def _split(url: str):
    try:
        return urlsplit(url)
    except ValueError:
        return None


def _query_names(url: str) -> list[str]:
    parts = _split(url)
    return [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)] if parts else []


def js_names(text: str) -> set[str]:
    names = set()
    for pattern in JS_PATTERNS:
        names.update(pattern.findall(text))
    for body in JS_OBJECT_RE.findall(text):
        names.update(JS_KEY_RE.findall(body))
    return {n for n in names if NAME_RE.match(n)}


def select_urls(urls: list[str], cap: int = URL_CAP_PER_HOST) -> list[str]:
    """One URL per (host, path, parameter names), most promising first, capped
    per host."""
    picked: dict[tuple, tuple[int, str]] = {}
    for url in urls:
        parts = _split(url)
        if not parts or not parts.hostname:
            continue
        path = parts.path or "/"
        if STATIC_RE.search(path) or RISKY_PATH_RE.search(path + "?" + parts.query):
            continue
        key = (parts.netloc.lower(), path, frozenset(_query_names(url)))
        rank = 0
        if DYNAMIC_RE.search(path) or "/api/" in path.lower():
            rank -= 4
        if parts.query:
            rank -= 2
        if path.lower().endswith((".html", ".htm")):
            rank += 2
        # One scheme per page, https preferred.
        candidate = (rank + (0 if parts.scheme == "https" else 1), urlunsplit(parts._replace(fragment="")))
        if key not in picked or candidate < picked[key]:
            picked[key] = candidate
    per_host: dict[str, int] = {}
    out = []
    for key, (_, url) in sorted(picked.items(), key=lambda kv: (kv[1][0], kv[1][1])):
        if per_host.get(key[0], 0) < cap:
            per_host[key[0]] = per_host.get(key[0], 0) + 1
            out.append(url)
    return out


# ------------------------------------------------------------------- collect

def collect(hosts: list[str], root: Path, timeout: int) -> tuple[dict, list[str], list[str]]:
    """({(name, source): example location}, GET candidates, POST form URLs)."""
    found: dict[tuple[str, str], str] = {}

    def add(name: str, source: str, where: str) -> None:
        if NAME_RE.match(name):
            found.setdefault((name, source), where)

    urls = filter_inscope_urls(runner.read_lines(root / "Loot" / "urls.txt"), hosts)
    for url in urls:
        for name in _query_names(url):
            add(name, "url", url)

    gets = list(urls) + [f"https://{h}/" for h in hosts]
    posts: list[str] = []

    # OpenAPI/Swagger schemas from the merged URL pool: every declared GET
    # endpoint joins the arjun candidate pool, and every declared query
    # parameter is recorded like a form field (the app itself declared it)
    # so gf triage sees it even if arjun hasn't run yet.
    for spec_url in [u for u in urls if OPENAPI_NAME_RE.search((_split(u).path or ""))]:
        resp = _get(spec_url, timeout)
        if resp is None or resp.status_code != 200:
            continue
        try:
            spec = json.loads(resp.text)
        except ValueError:
            continue
        paths = spec.get("paths") if isinstance(spec, dict) else None
        if not isinstance(paths, dict):
            continue
        for i, (path, ops) in enumerate(sorted(paths.items())):
            if i >= OPENAPI_PATH_CAP:
                break
            endpoint = urljoin(spec_url, path)
            if not filter_inscope_urls([endpoint], hosts):
                continue
            gets.append(endpoint)
            names: list[str] = []
            for op in (ops or {}).values():
                if isinstance(op, dict):
                    names += [n for n in _openapi_query_names(op) if n not in names]
            for name in names:
                add(name, "openapi", endpoint)
    for page_url in select_urls(gets):
        resp = _get(page_url, timeout)
        if resp is None or "html" not in resp.headers.get("content-type", "").lower():
            continue
        page = _Page()
        try:
            page.feed(resp.text)
            page.close()
        except (AssertionError, ValueError):
            continue  # HTMLParser gives up on some malformed markup
        for name in page.loose:
            add(name, "form", page_url)
        for action, method, names in page.forms:
            try:
                target = urljoin(page_url, action)
            except ValueError:
                continue
            for name in names:
                add(name, "form", target)
            if filter_inscope_urls([target], hosts):
                (posts if method == "POST" else gets).append(target)
        for href in page.links:
            try:
                link = urljoin(page_url, href)
            except ValueError:
                continue
            if filter_inscope_urls([link], hosts):
                gets.append(link)
                for name in _query_names(link):
                    add(name, "url", link)

    for js_url in _live_urls(root / "JS" / "js_live.txt"):
        if not filter_inscope_urls([js_url], hosts):
            continue
        resp = _get(js_url, timeout)
        if resp is not None:
            for name in js_names(resp.text):
                add(name, "js", js_url)
    recovered = root / "JS" / "recovered_src"
    for f in (sorted(recovered.rglob("*")) if recovered.is_dir() else []):
        if f.is_file():
            for name in js_names(f.read_text(errors="replace")):
                add(name, "js", f.relative_to(root).as_posix())

    return found, gets, posts


# --------------------------------------------------------------------- brute

# arjun 2.2.7 (current upstream) has an uncaught bug: initialize()'s
# "target returned HTTP %i" warning references the request CONFIG dict
# instead of the response (`request.status_code` where `request` is the
# parsed-URL dict), so any URL whose stability probe — which strips the
# original query, re-requests the bare path, then adds a random parameter
# without following redirects — comes back 400/413/418/429/503 kills the
# whole arjun process with AttributeError: 'dict' object has no attribute
# 'status_code'. The batch retry below already isolates such a URL (the
# rest of its batch still gets scanned); this signature records the KNOWN
# cause instead of a bare traceback tail that reads like an UNDERTOW crash.
ARJUN_UNHEALTHY_CRASH = "AttributeError: 'dict' object has no attribute 'status_code'"


def _run_arjun(get_urls: list[str], post_urls: list[str], names: list[str], outfile: Path,
               timeout: int, engagement_root: Path, hosts: list[str]) -> ToolResult:
    if not runner.have("arjun"):
        return ToolResult(tool="arjun", ran=False, error="not installed (pipx install arjun)")
    if not get_urls and not post_urls:
        return ToolResult(tool="arjun", ran=False, error="no in-scope URLs worth testing — arjun skipped")
    timeout = runner.effective_timeout("arjun", timeout)

    work = outfile.parent
    wordlist = work / ".param_wordlist.txt"
    runner.write_lines(wordlist, list(dict.fromkeys(names + runner.read_lines(COMMON_PARAMS))))
    batch_file, json_tmp = work / ".arjun_batch.txt", work / ".arjun_native.json"

    lines: list[str] = []
    errors: list[str] = []
    batches = [(method, urls[i:i + BATCH_SIZE])
               for method, urls in (("GET", get_urls), ("POST", post_urls))
               for i in range(0, len(urls), BATCH_SIZE)]
    total = len(batches)
    for number, (method, batch) in enumerate(batches, 1):  # retries are appended to this list
        runner.write_lines(batch_file, batch)
        json_tmp.unlink(missing_ok=True)
        try:
            # --disable-redirects is NOT passed: it triggers a confirmed, open
            # Arjun bug (AttributeError on response_1.status_code,
            # github.com/s0md3v/Arjun/issues/241) that crashes every URL in
            # the run, not just a bad one. Without it, Arjun's own liveness
            # check may follow a redirect off-scope for one GET per URL; the
            # in-scope recheck on its JSON output below is the compensating
            # control for that.
            proc = subprocess.run(
                ["arjun", "-i", str(batch_file), "-m", method, "-w", str(wordlist),
                 "-oJ", str(json_tmp), "-t", "5", "-T", "10"],
                capture_output=True, text=True, timeout=timeout,
            )
            runner.save_raw(engagement_root, f"arjun_{number}.txt", proc.stdout, proc.stderr)
            # No JSON with a clean exit just means nothing was found.
            if proc.returncode != 0 or "Traceback" in (proc.stderr or ""):
                last = (proc.stderr or proc.stdout or "").strip().splitlines()
                if len(batch) > 1:
                    # arjun dies on one bad URL and takes the batch with it
                    batches.extend((method, [url]) for url in batch)
                elif ARJUN_UNHEALTHY_CRASH in (proc.stderr or "") + (proc.stdout or ""):
                    errors.append(f"{batch[0]}: not scannable by arjun — known arjun 2.2.7 "
                                  "upstream bug (it crashes on any target whose stability "
                                  "probe returns 400/413/418/429/503; the URL is fine, "
                                  "arjun isn't)")
                else:
                    errors.append(f"{batch[0]}: {last[-1][:120] if last else f'exit {proc.returncode}'}")
        except subprocess.TimeoutExpired as exc:
            runner.save_raw(engagement_root, f"arjun_{number}.txt", exc.stdout or "", exc.stderr or "")
            errors.append(f"batch {number}: timeout after {timeout}s")

        # arjun writes its JSON as it goes, so read it even after a timeout.
        if json_tmp.exists():
            try:
                data = json.loads(json_tmp.read_text())
            except ValueError:
                errors.append(f"batch {number}: unreadable JSON")
                continue
            for url, info in sorted(data.items()):
                params = info.get("params", []) if isinstance(info, dict) else info
                # Arjun may have followed a redirect off-scope during its own
                # liveness check (see the note above); never report under a
                # URL this run didn't clear.
                if params and filter_inscope_urls([url], hosts):
                    tag = " [POST]" if method == "POST" else ""
                    lines.append(f"{url}{tag} -> params: {', '.join(params)}")
    for tmp in (wordlist, batch_file, json_tmp):
        tmp.unlink(missing_ok=True)

    lines = list(dict.fromkeys(lines))  # a retry can report a URL twice
    runner.write_lines(outfile, lines)
    error = None
    if errors:
        error = f"{len(errors)} run(s) incomplete — {errors[0]}"
    # outfile is only withheld when nothing at all completed -> shows as [FAIL]
    usable = lines or len(errors) < total
    return ToolResult(tool="arjun", ran=True, outfile=outfile if usable else None, lines=len(lines), error=error)


# -------------------------------------------------------------------- triage

def _with_params(url: str, names: list[str]) -> str:
    extra = "&".join(f"{n}=FUZZ" for n in names)
    return url + ("&" if "?" in url else "?") + extra


def _run_gf(category: str, urls: list[str], outfile: Path, timeout: int, engagement_root: Path) -> ToolResult:
    if not runner.have("gf"):
        return ToolResult(tool=f"gf-{category}", ran=False, error="not installed")
    try:
        proc = subprocess.run(["gf", category], input="\n".join(urls), capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        runner.save_raw(engagement_root, outfile.name, exc.stdout or "", exc.stderr or "")
        return ToolResult(tool=f"gf-{category}", ran=True, error=f"timeout after {timeout}s")

    runner.save_raw(engagement_root, outfile.name, proc.stdout, proc.stderr)
    # gf exits 1 on "no match"; anything on stderr means the pattern didn't load.
    if proc.returncode not in (0, 1) or (proc.stderr or "").strip():
        reason = (proc.stderr or f"exit {proc.returncode}").strip().splitlines()[0]
        return ToolResult(tool=f"gf-{category}", ran=True, returncode=proc.returncode, error=reason[:160])
    lines = sorted({ln.strip() for ln in proc.stdout.splitlines() if ln.strip()})
    runner.write_lines(outfile, lines)
    return ToolResult(tool=f"gf-{category}", ran=True, returncode=proc.returncode, outfile=outfile, lines=len(lines))


# ---------------------------------------------------------------- orchestrate

def run_stage6b(inscope_domain_file: Path, engagement_root: Path, *, timeout: int = 180) -> StageResult:
    stage = StageResult(stage="Stage 6b — Parameter Discovery")
    hosts = runner.read_lines(inscope_domain_file)
    if not hosts:
        stage.add(ToolResult(tool="parameters", ran=False, error="INSCOPE_domain.txt is empty"))
        return stage
    loot = engagement_root / "Loot"
    loot.mkdir(parents=True, exist_ok=True)

    found, gets, posts = collect(hosts, engagement_root, timeout)
    params_file = loot / "params.txt"
    runner.write_lines(params_file, [f"{name} [{source}] {where}" for (name, source), where in sorted(found.items())])
    stage.add(ToolResult(tool="params-passive", ran=True, outfile=params_file, lines=len(found)))

    # The cap covers GET and POST together; POST forms are kept first.
    post_urls = select_urls(posts)
    used: dict[str, int] = {}
    for url in post_urls:
        used[_split(url).netloc.lower()] = used.get(_split(url).netloc.lower(), 0) + 1
    get_urls = []
    for url in select_urls(gets):
        host = _split(url).netloc.lower()
        if used.get(host, 0) < URL_CAP_PER_HOST:
            used[host] = used.get(host, 0) + 1
            get_urls.append(url)

    arjun_file = loot / "arjun.txt"
    arjun_file.unlink(missing_ok=True)  # never carry an earlier run's hits into triage
    stage.add(_run_arjun(get_urls, post_urls, sorted({n for n, _ in found}), arjun_file, timeout, engagement_root, hosts))

    triage = set(filter_inscope_urls(runner.read_lines(loot / "urls.txt"), hosts))
    for line in runner.read_lines(arjun_file):
        url, _, params = line.partition(" -> params: ")
        triage.add(_with_params(url.removesuffix(" [POST]"), params.split(", ")))
    for (name, source), where in found.items():
        # openapi-declared params are app-declared exactly like form fields
        # are, so they earn the same direct gf triage rather than waiting on
        # an arjun hit to surface them.
        if source in ("form", "openapi") and filter_inscope_urls([where], hosts):
            triage.add(_with_params(where, [name]))

    vuln_dir = loot / "vuln_candidates"
    vuln_dir.mkdir(parents=True, exist_ok=True)
    for category in GF_CATEGORIES:
        stage.add(_run_gf(category, sorted(triage), vuln_dir / f"{category}.txt", timeout, engagement_root))
    return stage
