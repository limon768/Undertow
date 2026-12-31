"""verify/common.py -- shared engine for UNDERTOW's active vulnerability
verification scripts (verify/xss.py today; more vuln-class scripts to follow
the same pattern later).

Unlike modules/*.py (passive/standard-tool recon, Stages 1-11), everything
under verify/ sends crafted payloads to prove a Loot/vuln_candidates/ entry
is really exploitable. That is active testing beyond ordinary recon
authorization -- confirm the engagement's scope actually covers exploitation
before pointing one of these at a real client target, not just a throwaway
test site.

This is a deliberate, explicitly-invoked exception alongside absolute rule 5
in CLAUDE.md ("vuln candidates are for manual verification, never
auto-exploited"), not a change to the default pipeline: a human runs
verify/xss.py by hand, after the fact, against an already-completed
engagement folder. modules/grading.py and the default report never call
anything in this folder.

Reads an existing engagement folder: subdomain/INSCOPE_domain.txt (the hard
scope re-check, kept as a standalone copy here rather than importing the
modules/ package, since this tool is meant to run independently of it),
Loot/vuln_candidates/<vclass>.txt, Loot/arjun.txt, Loot/params.txt. Writes its
own named output file(s) under Loot/, same one-file-per-check convention as
the rest of the tool.
"""
from __future__ import annotations

import html
import random
import re
import string
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = "Mozilla/5.0 (compatible; UNDERTOW-verify/1.0)"

# Browser binaries tried in order for screenshot/execution evidence (shared by
# xss.py's richer browser_verify() and sqli.py's plainer screenshot-only
# capture). selenium-manager can't auto-resolve these offline, and Kali's
# python3-playwright package ships without its Node driver (cli.js missing)
# -- explicit paths are the reliable option here.
CHROMIUM_BINARIES = ["/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome"]
CHROMEDRIVER_BINARIES = ["/usr/bin/chromedriver", "/usr/local/bin/chromedriver"]


def find_binary(candidates: list[str]) -> str | None:
    for c in candidates:
        if Path(c).is_file():
            return c
    return None


def browser_available() -> bool:
    return bool(find_binary(CHROMIUM_BINARIES) and find_binary(CHROMEDRIVER_BINARIES))


def browser_screenshot(url: str, out_path: Path, timeout_s: float) -> dict:
    """Navigate headless Chromium to `url` and save a screenshot -- plain
    evidence capture, no alert/dialog handling (that's xss.py's own
    browser_verify(), which also has to prove real execution). Used by
    sqli.py's PoC generation, where the screenshot is just visual proof of
    the response a PoC request produces (an error page, a boolean true/false
    page, etc), not something that executes anything."""
    try:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options
        from selenium.webdriver.chrome.service import Service
    except ImportError:
        return {"available": False, "saved": False, "error": "selenium not installed"}

    chromium = find_binary(CHROMIUM_BINARIES)
    chromedriver = find_binary(CHROMEDRIVER_BINARIES)
    if not chromium or not chromedriver:
        return {"available": False, "saved": False, "error": "chromium/chromedriver binary not found"}

    opts = Options()
    opts.binary_location = chromium
    opts.add_argument("--headless=new")
    opts.add_argument("--no-sandbox")
    opts.add_argument("--ignore-certificate-errors")
    opts.add_argument("--window-size=1280,900")
    service = Service(executable_path=chromedriver)
    driver = None
    try:
        driver = webdriver.Chrome(options=opts, service=service)
        driver.set_page_load_timeout(timeout_s)
        try:
            driver.get(url)
        except Exception:
            pass
        try:
            driver.save_screenshot(str(out_path))
            return {"available": True, "saved": True, "error": None}
        except Exception as exc:
            return {"available": True, "saved": False, "error": str(exc)}
    except Exception as exc:
        return {"available": True, "saved": False, "error": str(exc)}
    finally:
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass


def build_session(cookie: str | None = None, headers: list[str] | None = None) -> requests.Session:
    """Requests session for in-scope probing. `cookie` is a raw Cookie header
    value ('a=b; c=d') and `headers` is a list of 'Name: Value' lines --
    operator-supplied auth for authenticated checks (stored XSS, authed
    pages) so the tool itself never stores or guesses credentials."""
    session = requests.Session()
    session.verify = False
    session.headers.update({"User-Agent": USER_AGENT})
    if cookie:
        session.headers["Cookie"] = cookie.strip()
    for header in headers or []:
        if ":" in header:
            name, value = header.split(":", 1)
            session.headers[name.strip()] = value.strip()
    return session


# --------------------------------------------------------------- scope

def inscope_hosts(engagement_root: Path) -> set[str]:
    f = engagement_root / "subdomain" / "INSCOPE_domain.txt"
    if not f.is_file():
        raise SystemExit(
            f"error: {f} not found -- point this at a completed UNDERTOW "
            f"engagement folder (a normal, --recon-only, or --scan run must "
            f"have already produced Stage 3's scope gate output)"
        )
    hosts = {
        ln.strip().lower().rstrip(".")
        for ln in f.read_text(errors="replace").splitlines()
        if ln.strip()
    }
    if not hosts:
        raise SystemExit(f"error: {f} is empty -- nothing in scope to test")
    return hosts


def is_inscope_url(url: str, hosts: set[str]) -> bool:
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return False
    host = (parts.hostname or "").lower().rstrip(".")
    return parts.scheme in ("http", "https") and host in hosts


def get_inscope(session: requests.Session, url: str, hosts: set[str], **kwargs):
    """GET, following redirects only while the destination stays in scope.
    Mirrors modules/scope.py's get_in_scope -- kept as its own copy since
    verify/ is a standalone tool, not a modules/ import.

    ValueError note: requests parses the redirect Location header with
    urlsplit even when allow_redirects=False (it eagerly attaches r._next),
    so a payload-mangled Location -- e.g. a reflected parameter that makes
    the netloc bracketed -- raises ValueError("Invalid IPv6 URL") out of
    session.get itself. That is NOT a requests.RequestException, so every
    caller must catch ValueError alongside it (found live: the Northstar
    testbed's /redirect?url= endpoint builds its Location from the param,
    and a mutation payload there crashed the whole verify run at
    candidate 56 with all results unwritten)."""
    resp = None
    for _ in range(5):
        resp = session.get(url, allow_redirects=False, **kwargs)
        location = resp.headers.get("Location")
        if not (300 <= resp.status_code < 400 and location):
            return resp
        try:
            url = urllib.parse.urljoin(url, location)
        except ValueError:
            return resp  # unparseable Location: treat as a terminal response
        if not is_inscope_url(url, hosts):
            return resp
    return resp


# --------------------------------------------------------------- candidates

@dataclass
class Candidate:
    url: str
    param: str
    method: str = "GET"   # GET or POST
    source: str = ""      # which Loot/ file this came from, for triage confidence


def _url_params(url: str) -> list[str]:
    parts = urlsplit(url)
    return [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]


def set_param(url: str, name: str, value: str) -> str:
    """url with query parameter `name`'s value replaced by `value` (first
    occurrence only; any other same-named duplicate is dropped -- the only
    known source of those is URL-list merging upstream, not a real
    multi-value test case worth preserving here)."""
    parts = urlsplit(url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    new_pairs = []
    replaced = False
    for k, v in pairs:
        if k == name and not replaced:
            new_pairs.append((k, value))
            replaced = True
        elif k == name:
            continue
        else:
            new_pairs.append((k, v))
    if not replaced:
        new_pairs.append((name, value))
    new_query = urlencode(new_pairs, quote_via=urllib.parse.quote)
    return urlunsplit(parts._replace(query=new_query))


_PARAMS_LINE = re.compile(r"^(\S+)\s+\[(\w+)\]\s+(\S.*)$")


def load_candidates(engagement_root: Path, vclass: str, hosts: set[str]) -> list[Candidate]:
    """Every (url, param) pair worth testing for one vuln class, pulled from
    three sources and deduped: gf's Loot/vuln_candidates/<vclass>.txt (URLs
    whose existing query string already looked suspicious), Loot/arjun.txt
    (parameters arjun confirmed are live, GET or POST), and Loot/params.txt
    (every parameter name collected from URLs/forms/JS, a wider net than gf's
    pattern match catches). Every candidate is re-checked against
    INSCOPE_domain.txt here regardless of which file it came from -- never
    trust that an upstream file already enforced scope."""
    seen: set[tuple[str, str, str]] = set()
    out: list[Candidate] = []

    def add(url: str, param: str, method: str, source: str) -> None:
        if not is_inscope_url(url, hosts):
            return
        key = (url.split("?", 1)[0].rstrip("/"), param, method)
        if key in seen:
            return
        seen.add(key)
        out.append(Candidate(url=url, param=param, method=method, source=source))

    cand_file = engagement_root / "Loot" / "vuln_candidates" / f"{vclass}.txt"
    if cand_file.is_file():
        for line in cand_file.read_text(errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            for p in _url_params(line):
                add(line, p, "GET", cand_file.name)

    # Parameter brute-force hits: Loot/x8.txt (preferred tool) and/or the
    # legacy/fallback Loot/arjun.txt -- same line format, one file per tool.
    for brute_name in ("x8.txt", "arjun.txt"):
        brute_file = engagement_root / "Loot" / brute_name
        if not brute_file.is_file():
            continue
        for line in brute_file.read_text(errors="replace").splitlines():
            url_part, sep, rest = line.partition(" -> params: ")
            if not sep:
                continue
            method = "POST" if url_part.endswith(" [POST]") else "GET"
            url = url_part[: -len(" [POST]")] if method == "POST" else url_part
            url = url.strip()
            for p in (x.strip() for x in rest.split(",")):
                if p:
                    add(url, p, method, brute_name)

    params_file = engagement_root / "Loot" / "params.txt"
    if params_file.is_file():
        for line in params_file.read_text(errors="replace").splitlines():
            m = _PARAMS_LINE.match(line.strip())
            if not m:
                continue
            name, src, where = m.groups()
            if not where.startswith(("http://", "https://")):
                continue  # a bare filename/relative path we can't build a request from
            add(where, name, "GET", "params.txt")

    return out


# --------------------------------------------------------------- misc

def random_marker(prefix: str = "utwxss") -> str:
    return prefix + "".join(random.choices(string.ascii_lowercase + string.digits, k=8))


# --------------------------------------------------------------- per-finding PoC output

def finding_folder(root: Path, vclass: str, index: int, host: str, param: str) -> Path:
    """Loot/verification/<vclass>/<NNN>_<host>_<param>/ -- one folder per
    confirmed finding, holding that finding's own standalone poc.html (and,
    where captured, screenshot.png), separate from the aggregate
    Loot/<vclass>_verification.json/.txt summary files a vuln script still
    writes at the engagement root for grading/report integration."""
    slug = re.sub(r"[^a-z0-9]+", "-", f"{host}_{param}".lower()).strip("-")[:60] or "finding"
    d = root / "Loot" / "verification" / vclass / f"{index:03d}_{slug}"
    d.mkdir(parents=True, exist_ok=True)
    return d


POC_HTML_TEMPLATE = """<!DOCTYPE html>
<html>
<head>
  <title>{title}</title>
  <meta charset="UTF-8">
  <style>
    body {{ font-family: -apple-system, "Segoe UI", Arial, sans-serif; max-width: 900px;
           margin: 2rem auto; padding: 0 1rem; color: #1a1a1a; line-height: 1.55; }}
    h1 {{ border-bottom: 3px solid #c0392b; padding-bottom: .3rem; margin-bottom: .2rem; }}
    h2 {{ color: #555; font-weight: normal; margin-top: 0; }}
    h3 {{ color: #c0392b; margin-top: 2rem; border-bottom: 1px solid #ddd; padding-bottom: .2rem; }}
    .badge {{ display: inline-block; background: #c0392b; color: #fff; padding: .2rem .7rem;
             border-radius: 4px; font-size: .8rem; font-weight: bold; letter-spacing: .03em; }}
    .meta {{ color: #777; font-size: .9rem; }}
    pre {{ background: #1e1e1e; color: #d4d4d4; padding: 1rem; border-radius: 6px;
          overflow-x: auto; font-size: .85rem; white-space: pre-wrap; word-break: break-word; }}
    code {{ font-family: Consolas, Menlo, monospace; }}
    .evidence img {{ max-width: 100%; border: 1px solid #ccc; border-radius: 4px;
                     box-shadow: 0 2px 10px rgba(0,0,0,.15); margin-top: .5rem; }}
    ul, ol {{ padding-left: 1.4rem; }}
    footer {{ margin-top: 3rem; color: #999; font-size: .8rem; border-top: 1px solid #eee;
             padding-top: 1rem; }}
  </style>
</head>
<body>
  <span class="badge">{severity}</span>
  <h1>{vuln_type}</h1>
  <h2>Target: {target}</h2>
  <p class="meta">Source: {source} &middot; Method: {method} &middot; Parameter: <code>{param}</code></p>

  <h3>Description</h3>
  <p>{description}</p>

  <h3>Impact</h3>
  <p>{impact}</p>

  <h3>Proof of Concept</h3>
  {poc_block}

  {evidence_block}

  <h3>Steps to Reproduce</h3>
  <ol>
{steps_html}
  </ol>

  <h3>Environment</h3>
  <ul>
{environment_html}
  </ul>

  <footer>Generated by UNDERTOW verify/ -- active vulnerability verification, not part of the
  default recon pipeline. Confirm engagement authorization before using this PoC further.</footer>
</body>
</html>
"""


def render_poc_html(*, title: str, vuln_type: str, target: str, source: str, method: str,
                    param: str, severity: str, description: str, impact: str,
                    poc_block: str, steps: list[str], environment: list[str],
                    evidence_block: str = "") -> str:
    """Fill the standalone per-finding PoC template. Every caller-supplied
    piece of free text (description/impact/steps/environment) must already
    be safe to place as HTML -- callers building these from attacker-
    controlled payload/URL text must html.escape() it themselves first
    (this function does not re-escape, since poc_block/evidence_block often
    need to carry real, unescaped markup -- e.g. xss.py's live exploit
    <script>/<form> -- that escaping would break)."""
    steps_html = "\n".join(f"    <li>{s}</li>" for s in steps)
    environment_html = "\n".join(f"    <li>{e}</li>" for e in environment)
    return POC_HTML_TEMPLATE.format(
        title=title, vuln_type=vuln_type, target=target, source=source, method=method,
        param=param, severity=severity, description=description, impact=impact,
        poc_block=poc_block, steps_html=steps_html, environment_html=environment_html,
        evidence_block=evidence_block,
    )
