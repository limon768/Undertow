#!/usr/bin/env python3
"""verify/idor.py -- IDOR / broken-access-control verification against an
UNDERTOW engagement's own recon output.

    python3 verify/idor.py <engagement_folder> [--timeout 10] [--delay 0.2]
                           [--max-candidates 150]
                           [--cookie COOKIE] [--header 'Name: Value']

Same explicitly-invoked, scope-gated pattern as verify/xss.py, sqli.py,
lfi.py, ssrf.py and ssti.py (see verify/common.py's docstring and CLAUDE.md's
"verify/" section). It sends live authorization probes at in-scope hosts --
confirm the engagement's authorization covers active exploitation testing
first.

This class is the hardest to automate honestly because most IDOR needs an
authenticated session to mean anything. The tool never guesses or stores
credentials; where an operator supplies a session (--cookie/--header, the
same mechanism xss.py's stored-XSS pass uses) the authenticated tier is
enabled, otherwise those candidates are surfaced for manual review.

Methodology:

  1. Unauthenticated endpoint exposure: every GET endpoint surfaced by recon
     (the idor candidate pool + Stage 6c's api_endpoints.json rows that are
     not marked auth-required) is fetched with no credentials. A response
     CONFIRMS only when it carries a sensitive structured-data signature:
       - JSON containing credential/secret fields (password, api_token,
         reset_token, secret, private_key, ...) or email+identity records
       - a CSV export whose header has credential columns (password/token)
         and at least one data row
     Values are masked in evidence; identifiers (ids, trackings, emails,
     usernames) found in any JSON response are harvested into a value pool.

  2. Unauthenticated object-reference swapping: for candidates whose param
     looks like an object reference (id/user/user_id/account/customer/
     tracking/email/...) or a selector (report/type/view/...), values from
     the harvested pool (or a small selector-value ladder) are probed. It
     confirms only when DISTINCT object records containing sensitive fields
     are returned for >=2 different object values (never just a 200), or
     when a selector value returns a sensitive export.

  3. Authenticated object swap (only with --cookie/--header): an
     authenticated crawl of the engagement's own URL pool (auth-ish seeds
     first, e.g. portal/admin/account) discovers parameterized in-scope
     links with their real self-object values (e.g. /portal/invoice?id=1042).
     Each candidate is fetched as baseline, then the object reference is
     swapped for other values from the pool. A swapped response CONFIRMS
     cross-owner access only with a real ownership proof:
       (a) identity markers (emails / "customer #<id>" references) in the
           swapped response are disjoint from the self baseline, or
       (b) the swapped object identifier is absent from the authenticated
           self listing (same path without the parameter) yet its detail
           request returns a record containing it.
     A swapped 200 with distinct content but no ownership proof becomes
     needs_manual_review (two-account verification), never "confirmed".

Synthetic `=FUZZ` placeholder params (Stage 6b gf-triage URLs) are dropped
from probe URLs (same shadowing fix as the other verifiers).

Output: Loot/verification/idor/idor_verification.txt + .json + an overview
all_findings.html plus one poc.html folder per confirmed finding.
"""
from __future__ import annotations

import argparse
import base64
import csv
import html
import json
import re
import shlex
import sys
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import parse_qsl, quote, urljoin, urlsplit, urlunsplit

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common  # noqa: E402


# --------------------------------------------------------------- patterns

SENSITIVE_KEY_RE = re.compile(
    r"^(?:password|passwd|pwd|password_hash|pass_hash|secret|client_secret|"
    r"api[_-]?key|api[_-]?token|access[_-]?token|refresh[_-]?token|reset[_-]?token|"
    r"session[_-]?token|private[_-]?key|ssn|credit[_-]?card)$", re.IGNORECASE)
EMAIL_KEY_RE = re.compile(r"^(?:e?mail|email_address)$", re.IGNORECASE)
IDENTITY_KEY_RE = re.compile(r"^(?:username|user|full_name|name|display_name)$", re.IGNORECASE)

OBJECT_PARAM_RE = re.compile(
    r"^(?:id|uid|user|user_id|userid|account|account_id|customer|customer_id|"
    r"invoice|invoice_id|order|order_id|doc|document|document_id|member|member_id|"
    r"profile|record|item|resource|tracking|tracking_number|shipment|reference|"
    r"username|email)$", re.IGNORECASE)
SELECTOR_PARAM_RE = re.compile(
    r"^(?:report|type|view|resource|export|format|table|list|mode|kind|section|scope)$",
    re.IGNORECASE)
SELECTOR_VALUES = ("users", "user", "shipments", "customers", "accounts", "orders",
                   "invoices", "products", "items", "all", "admin", "export", "csv", "json")
AUTH_PATH_RE = re.compile(
    r"^/(?:portal|account|profile|dashboard|admin|my|member|private|"
    r"billing|settings)(?:/|$)", re.IGNORECASE)
SKIP_PATH_RE = re.compile(
    r"log-?out|sign-?out|delete|remove|destroy|unsubscribe|deactivate", re.IGNORECASE)
STATIC_EXT_RE = re.compile(
    r"\.(js|mjs|css|map|png|jpe?g|gif|svg|ico|webp|woff2?|ttf|eot|otf|mp[34]|webm|"
    r"pdf|docx?|xlsx?|zip|gz|txt|xml)$", re.IGNORECASE)

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_OWNER_REF_RE = re.compile(
    r"(?i)\b(?:customer|account|owner|user|client|member)\s*(?:#|no\.?|id)?\s*[:#]?\s*(\d{2,})\b")
_NOT_FOUND_RE = re.compile(
    r"not found|no [\w-]+ (?:found|matched|returned)|no (?:results|records|items|data|such)|"
    r"does not exist", re.IGNORECASE)


def probe_url(cand: "common.Candidate", value: str) -> str:
    """cand.url with `cand.param` set to `value`, dropping other params whose
    value is the synthetic "FUZZ" placeholder."""
    parts = urlsplit(cand.url)
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    rendered: list[str] = []
    replaced = False
    for k, v in pairs:
        if k == cand.param and not replaced:
            rendered.append(f"{quote(k)}={quote(value, safe='')}")
            replaced = True
        elif k == cand.param:
            continue
        elif v == "FUZZ":
            continue
        else:
            rendered.append(f"{quote(k)}={quote(v, safe='')}")
    if not replaced:
        rendered.append(f"{quote(cand.param)}={quote(value, safe='')}")
    return urlunsplit(parts._replace(query="&".join(rendered)))


def _mask(value: str) -> str:
    s = str(value).strip()
    if len(s) <= 6:
        return "***"
    return s[:2] + "***" + s[-2:]


# --------------------------------------------------------------- sensitive-data scan

def new_pool() -> dict:
    return {"ids": set(), "tokens": set(), "emails": set(), "usernames": set()}


def _add_pool(target: set[str], value: str, cap: int = 40) -> None:
    if value and value not in target and len(target) < cap:
        target.add(value)


def _harvest_fields(key_lower: str, value, pool: dict) -> None:
    if not isinstance(value, (int, str)) or isinstance(value, bool):
        return
    sv = str(value).strip()
    if not sv:
        return
    if key_lower in ("id", "user_id", "customer_id", "uid", "account_id") \
            and sv.isdigit() and len(sv) <= 12:
        _add_pool(pool["ids"], sv)
    elif key_lower in ("tracking", "tracking_number", "shipment", "shipment_id",
                       "reference", "invoice", "invoice_id", "order", "order_id") \
            and 2 <= len(sv) <= 40:
        _add_pool(pool["tokens"], sv)
    elif key_lower in ("email", "email_address") and "@" in sv and " " not in sv:
        _add_pool(pool["emails"], sv)
    elif key_lower in ("username", "user") and 1 <= len(sv) <= 40 \
            and "@" not in sv and " " not in sv:
        _add_pool(pool["usernames"], sv)


def _walk_json(node, cred_keys: set, pii: dict, pool: dict | None) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            kl = str(k).lower()
            if isinstance(v, (str, int)) and not isinstance(v, bool) and str(v).strip():
                if SENSITIVE_KEY_RE.match(kl):
                    cred_keys.add(kl)
                if EMAIL_KEY_RE.match(kl):
                    pii["email"] = True
                if IDENTITY_KEY_RE.match(kl):
                    pii["identity"] = True
            if pool is not None:
                _harvest_fields(kl, v, pool)
            if isinstance(v, (dict, list)):
                _walk_json(v, cred_keys, pii, pool)
    elif isinstance(node, list):
        for x in node:
            _walk_json(x, cred_keys, pii, pool)


def scan_csv_sensitive(text: str) -> dict | None:
    lines = [ln for ln in (text or "").splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    try:
        header = [c.strip().lower() for c in next(csv.reader([lines[0]]))]
    except (csv.Error, StopIteration):
        return None
    if len(header) < 3:
        return None
    cred_cols = sorted({h for h in header if SENSITIVE_KEY_RE.match(h)})
    if not cred_cols:
        return None
    try:
        rows = sum(1 for _ in csv.reader(lines[1:]))
    except csv.Error:
        rows = len(lines) - 1
    if rows < 1:
        return None
    pii_cols = sorted({h for h in header if EMAIL_KEY_RE.match(h)
                       or h in ("full_name", "phone", "name")})
    return {"columns": cred_cols, "pii_columns": pii_cols, "rows": rows}


def analyze_body(text: str, pool: dict | None = None) -> dict | None:
    """Sensitive structured-data signature in a response, or None. Also
    harvests identifier values from any JSON body into `pool` when given."""
    stripped = (text or "").strip()
    if stripped.startswith(("{", "[")):
        try:
            data = json.loads(stripped)
        except ValueError:
            data = None
        if data is not None:
            cred_keys: set[str] = set()
            pii = {"email": False, "identity": False}
            _walk_json(data, cred_keys, pii, pool)
            if cred_keys:
                return {"format": "json",
                        "evidence_name": "unauthenticated_credential_fields",
                        "detail": "credential/secret JSON fields exposed: "
                                  + ", ".join(sorted(cred_keys)),
                        "creds": sorted(cred_keys),
                        "pii": bool(pii["email"] and pii["identity"])}
            if pii["email"] and pii["identity"]:
                return {"format": "json",
                        "evidence_name": "unauthenticated_pii_records",
                        "detail": "JSON records expose email + identity fields",
                        "creds": [], "pii": True}
    csv_hit = scan_csv_sensitive(text)
    if csv_hit:
        detail = ("CSV export columns: " + ", ".join(csv_hit["columns"])
                  + (f" (PII: {', '.join(csv_hit['pii_columns'])})"
                     if csv_hit["pii_columns"] else "")
                  + f"; {csv_hit['rows']} data row(s)")
        return {"format": "csv", "evidence_name": "csv_credential_export",
                "detail": detail, "creds": csv_hit["columns"],
                "pii": bool(csv_hit["pii_columns"])}
    return None


def _identity_markers(text: str) -> set[str]:
    markers: set[str] = set()
    for m in _EMAIL_RE.findall(text or ""):
        markers.add("email:" + m.lower())
    for m in _OWNER_REF_RE.finditer(text or ""):
        markers.add("owner:" + m.group(1))
    return markers


# --------------------------------------------------------------- value pool / selectors

def probe_values_for(cand: "common.Candidate", pool: dict) -> list[str]:
    pl = cand.param.lower()
    values: list[str] = []
    if any(k in pl for k in ("track", "shipment", "order", "reference", "invoice")):
        values = sorted(pool["tokens"])[:6]
    elif "mail" in pl:
        values = sorted(pool["emails"])[:5]
    elif pl in ("username", "user"):
        values = sorted(pool["usernames"])[:3] + sorted(pool["ids"])[:4]
    elif OBJECT_PARAM_RE.match(pl):
        values = sorted(pool["ids"])[:6]
    elif SELECTOR_PARAM_RE.match(pl):
        values = list(SELECTOR_VALUES)
    else:
        return []
    own = dict(parse_qsl(urlsplit(cand.url).query, keep_blank_values=True)).get(cand.param, "")
    if own and own != "FUZZ" and own not in values:
        values = [own] + values
    return list(dict.fromkeys(values))


# --------------------------------------------------------------- unauthenticated tiers

def collect_endpoints(candidates: list["common.Candidate"], root: Path,
                      hosts: set[str]) -> list[str]:
    endpoints: dict[str, str] = {}

    def add(url: str) -> None:
        try:
            parts = urlsplit(url)
        except ValueError:
            return
        if parts.scheme not in ("http", "https") or not parts.hostname:
            return
        base = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
        if common.is_inscope_url(base, hosts):
            endpoints.setdefault(base, base)

    for c in candidates:
        if c.method == "GET":
            add(c.url)
    api_file = root / "Loot" / "api_endpoints.json"
    if api_file.is_file():
        try:
            rows = json.loads(api_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            rows = []
        for r in rows if isinstance(rows, list) else []:
            if isinstance(r, dict) and str(r.get("method", "GET")).upper() == "GET" \
                    and r.get("auth_required") not in ("yes", "not_tested"):
                add(str(r.get("url", "")))
    return list(endpoints.values())


def run_endpoint_check(anon, base_url: str, timeout: float, delay: float,
                       pool: dict) -> dict:
    time.sleep(delay)
    try:
        resp = anon.get(base_url, timeout=timeout, allow_redirects=False)
    except (requests.exceptions.RequestException, ValueError) as exc:
        return {"ok": False, "error": str(exc), "endpoint": base_url}
    out = {"endpoint": base_url, "status": resp.status_code}
    if resp.status_code == 200:
        analysis = analyze_body(resp.text, pool)
        out["analysis"] = analysis
    return out


def run_unauth_swap(anon, cand: "common.Candidate", hosts: set[str], pool: dict,
                    timeout: float, delay: float) -> dict:
    values = probe_values_for(cand, pool)
    if not values:
        return {"confirmed": False, "verdict": "no_signal", "attempts": []}
    is_selector = bool(SELECTOR_PARAM_RE.match(cand.param.lower()))
    attempts: list[dict] = []
    sensitive: dict[str, tuple[str, dict, str]] = {}  # normalized body -> (value, analysis, url)
    for value in values[:10]:
        url = probe_url(cand, value)
        if not common.is_inscope_url(url, hosts):
            continue
        time.sleep(delay)
        try:
            resp = anon.get(url, timeout=timeout, allow_redirects=False)
        except (requests.exceptions.RequestException, ValueError) as exc:
            attempts.append({"value": value, "error": str(exc)})
            continue
        rec = {"value": value, "status": resp.status_code, "length": len(resp.content)}
        attempts.append(rec)
        if resp.status_code != 200:
            continue
        analysis = analyze_body(resp.text)
        if analysis:
            rec["sensitive"] = analysis["evidence_name"]
            norm = re.sub(r"\s+", " ", resp.text.strip())
            sensitive.setdefault(norm, (value, analysis, url))
            if is_selector:
                break  # first sensitive selector value is enough
    if not sensitive:
        return {"confirmed": False, "verdict": "no_signal", "attempts": attempts}
    value, analysis, url = next(iter(sensitive.values()))
    if is_selector:
        return {
            "confirmed": True, "verdict": "confirmed_access_control",
            "technique": "selector_value_exposure",
            "variant": f"{cand.param}={value}",
            "evidence_name": analysis["evidence_name"],
            "evidence_payload": f"{cand.param}={value}",
            "evidence_signature": analysis["detail"],
            "probe_url": url, "attempts": attempts,
        }
    if len(sensitive) >= 2:
        return {
            "confirmed": True, "verdict": "confirmed_access_control",
            "technique": "unauthenticated_object_swap",
            "variant": "object_swap",
            "evidence_name": analysis["evidence_name"],
            "evidence_payload": f"{cand.param}={value}",
            "evidence_signature": (
                analysis["detail"]
                + f"; {len(sensitive)} distinct object records read unauthenticated "
                  f"by varying {cand.param}"),
            "probe_url": url, "attempts": attempts,
        }
    return {"confirmed": False, "verdict": "no_signal", "attempts": attempts}


# --------------------------------------------------------------- authenticated tier

class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.links: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            a = dict(attrs)
            if a.get("href"):
                self.links.append(a["href"])


def auth_crawl(session, root: Path, hosts: set[str], timeout: float,
               max_pages: int = 120) -> tuple[list["common.Candidate"], int]:
    """Authenticated crawl over the engagement's own URL pool (auth-ish
    paths first). Returns (parameterized in-scope auth-area link candidates
    with their real self-object values, pages fetched)."""
    urls_file = root / "Loot" / "urls.txt"
    seeds: list[str] = []
    if urls_file.is_file():
        for line in urls_file.read_text(errors="replace").splitlines():
            url = line.strip().split("#", 1)[0]
            if not url or not common.is_inscope_url(url, hosts):
                continue
            path = urlsplit(url).path or "/"
            if STATIC_EXT_RE.search(path) or SKIP_PATH_RE.search(path):
                continue
            seeds.append(url)
    auth_seeds = [s for s in seeds if AUTH_PATH_RE.search(urlsplit(s).path or "/")]
    restricted = bool(auth_seeds)
    queue = list(dict.fromkeys(auth_seeds or seeds))[:max_pages]
    visited: set[str] = set()
    fetched = 0
    found: list[common.Candidate] = []
    seen_pairs: set[tuple[str, str, str]] = set()

    while queue and len(visited) < max_pages:
        page = queue.pop(0).split("#", 1)[0]
        if page in visited or not common.is_inscope_url(page, hosts):
            continue
        visited.add(page)
        try:
            resp = session.get(page, timeout=timeout, allow_redirects=False)
        except (requests.exceptions.RequestException, ValueError):
            continue
        if resp.status_code in (301, 302, 303, 307, 308):
            loc = resp.headers.get("Location")
            if loc:
                try:
                    target = urljoin(page, loc).split("#", 1)[0]
                except ValueError:
                    target = ""
                if target and common.is_inscope_url(target, hosts) and target not in visited:
                    tpath = urlsplit(target).path or "/"
                    if (not STATIC_EXT_RE.search(tpath) and not SKIP_PATH_RE.search(tpath)
                            and (not restricted or AUTH_PATH_RE.search(tpath))):
                        queue.append(target)
            continue
        if resp.status_code != 200 or "html" not in resp.headers.get("Content-Type", "").lower():
            continue
        fetched += 1
        parser = _Links()
        try:
            parser.feed(resp.text)
            parser.close()
        except (AssertionError, ValueError):
            continue
        for href in parser.links:
            try:
                link = urljoin(page, href).split("#", 1)[0]
            except ValueError:
                continue
            if not common.is_inscope_url(link, hosts):
                continue
            path = urlsplit(link).path or "/"
            if STATIC_EXT_RE.search(path) or SKIP_PATH_RE.search(path):
                continue
            if restricted and not AUTH_PATH_RE.search(path):
                continue
            pairs = parse_qsl(urlsplit(link).query, keep_blank_values=True)
            if pairs:
                for k, v in pairs:
                    if not v or v == "FUZZ":
                        continue
                    key = (link.split("?", 1)[0].rstrip("/"), k, "GET")
                    if key not in seen_pairs:
                        seen_pairs.add(key)
                        found.append(common.Candidate(url=link, param=k, method="GET",
                                                      source="auth-crawl"))
            if link not in visited and link not in queue and len(visited) < max_pages:
                queue.append(link)
    return found, fetched


def run_auth_candidate(auth, cand: "common.Candidate", hosts: set[str], pool: dict,
                       timeout: float, delay: float) -> dict:
    own = dict(parse_qsl(urlsplit(cand.url).query, keep_blank_values=True)).get(cand.param, "")
    if not own or own == "FUZZ":
        return {"confirmed": False, "verdict": "no_signal", "attempts": []}
    baseline_url = probe_url(cand, own)
    if not common.is_inscope_url(baseline_url, hosts):
        return {"confirmed": False, "verdict": "no_signal", "attempts": []}
    time.sleep(delay)
    try:
        base_resp = auth.get(baseline_url, timeout=timeout, allow_redirects=False)
    except (requests.exceptions.RequestException, ValueError) as exc:
        return {"error": str(exc), "attempts": []}
    attempts: list[dict] = [{"value": own, "status": base_resp.status_code,
                             "role": "self-baseline"}]
    if base_resp.status_code != 200:
        return {"confirmed": False, "verdict": "no_signal", "attempts": attempts}
    baseline_text = base_resp.text
    baseline_markers = _identity_markers(baseline_text)

    parts = urlsplit(cand.url)
    self_list_url = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    self_list_text = ""
    time.sleep(delay)
    try:
        self_resp = auth.get(self_list_url, timeout=timeout, allow_redirects=False)
        if self_resp.status_code == 200:
            self_list_text = self_resp.text
    except (requests.exceptions.RequestException, ValueError):
        pass

    values = [v for v in probe_values_for(cand, pool) if v != own]
    if own.isdigit():
        for delta in (1, -1, 2):
            nv = str(int(own) + delta)
            if nv != own and nv not in values:
                values.append(nv)
    review_hits: list[dict] = []
    for value in values[:8]:
        url = probe_url(cand, value)
        if not common.is_inscope_url(url, hosts):
            continue
        time.sleep(delay)
        try:
            resp = auth.get(url, timeout=timeout, allow_redirects=False)
        except (requests.exceptions.RequestException, ValueError) as exc:
            attempts.append({"value": value, "error": str(exc)})
            continue
        attempts.append({"value": value, "status": resp.status_code,
                         "length": len(resp.content)})
        if resp.status_code != 200:
            continue
        text = resp.text
        if re.sub(r"\s+", " ", text.strip()) == re.sub(r"\s+", " ", baseline_text.strip()):
            continue  # same object (or the parameter was ignored)
        if _NOT_FOUND_RE.search(text):
            continue  # "no invoice found" / "no matching record" style page
        swapped_markers = _identity_markers(text)
        new_markers = swapped_markers - baseline_markers
        lost_markers = baseline_markers - swapped_markers
        if new_markers and lost_markers:
            return {
                "confirmed": True, "verdict": "confirmed_access_control",
                "technique": "authenticated_object_swap",
                "variant": "cross_identity",
                "evidence_name": "identity_mismatch",
                "evidence_payload": f"{cand.param}={value}",
                "evidence_signature": (
                    "swapped object exposes different identity markers: "
                    f"new={sorted(new_markers)[:3]} missing={sorted(lost_markers)[:3]}"),
                "probe_url": url, "attempts": attempts,
            }
        if self_list_text and value not in self_list_text and value in text:
            return {
                "confirmed": True, "verdict": "confirmed_access_control",
                "technique": "authenticated_object_swap",
                "variant": "not_in_self_listing",
                "evidence_name": "object_outside_own_listing",
                "evidence_payload": f"{cand.param}={value}",
                "evidence_signature": (
                    f"{cand.param}={value} is not present in the authenticated self listing "
                    f"({self_list_url}) yet the detail request returned a record for it"),
                "probe_url": url, "attempts": attempts,
            }
        review_hits.append({"value": value, "url": url, "length": len(resp.content)})
    if review_hits:
        return {"confirmed": False, "verdict": "needs_manual_review",
                "review_reason": (
                    f"authenticated object swap for {cand.param} returned distinct 200 "
                    "content but ownership could not be proven automatically -- verify "
                    "with a second account"),
                "review_hit": review_hits[0], "attempts": attempts}
    return {"confirmed": False, "verdict": "no_signal", "attempts": attempts}


# --------------------------------------------------------------- PoC documents

def build_poc_html(cand: "common.Candidate", row: dict, poc_url: str) -> str:
    host = urlsplit(cand.url).hostname or cand.url
    technique = row.get("technique") or ""
    esc_param = html.escape(cand.param)
    esc_url = html.escape(cand.url)
    esc_curl = html.escape(row["poc_curl"])
    esc_payload = html.escape(str(row.get("evidence_payload") or ""))
    esc_sig = html.escape(str(row.get("evidence_signature") or ""))
    if technique == "authenticated_object_swap":
        description = (
            f"An authenticated session can redirect the <code>{esc_param}</code> reference on "
            f"{esc_url} to another object ({esc_payload}): the swapped request returns a record "
            f"that provably belongs to another owner. {esc_sig}"
        )
        impact = (
            "Any logged-in user can read other customers' records (invoices, profiles, "
            "shipments, ...) merely by changing an object identifier -- a classic IDOR/BOLA "
            "exposing personal data, credentials or billing information across accounts. "
            "The PoC request needs the operator-supplied session cookie that was used during "
            "verification."
        )
    elif technique == "unauthenticated_object_swap":
        description = (
            f"Varying the <code>{esc_param}</code> object reference on {esc_url} returns "
            "distinct per-object records containing sensitive fields to an unauthenticated "
            f"caller ({esc_sig}). The PoC shows one such record ({esc_payload})."
        )
        impact = (
            "An unauthenticated attacker can enumerate and read per-object records "
            "(emails, tokens, reset tokens, personal data) by iterating identifiers -- "
            "missing authentication/authorization on the object endpoint."
        )
    elif technique == "selector_value_exposure":
        description = (
            f"Supplying <code>{esc_payload}</code> to the selector parameter on {esc_url} "
            f"returns a sensitive export to an unauthenticated caller: {esc_sig}."
        )
        impact = (
            "An unauthenticated attacker can request privileged data exports (credentials, "
            "personal data) through a report/resource selector parameter -- broken access "
            "control on the export function."
        )
    else:  # unauthenticated_exposure
        description = (
            f"An unauthenticated request to {esc_url} returns sensitive structured data: "
            f"{esc_sig}."
        )
        impact = (
            "An unauthenticated attacker can retrieve sensitive records (credentials, tokens, "
            "personal data) from this endpoint without any authentication -- broken access "
            "control / excessive data exposure."
        )
    steps = [
        "Run the PoC command above from a terminal with network access to the target "
        "(reproduces the confirming request standalone).",
        "Compare the response against a baseline request using the parameter's original value.",
        "Observe the sensitive fields / distinct object records described above.",
    ]
    environment = [
        "curl (or any HTTP client)",
        f"Target: {html.escape(host)}",
        f"Evidence: {esc_sig}",
    ]
    return common.render_poc_html(
        title=f"IDOR / Broken Access Control PoC - {host}",
        vuln_type="IDOR / Broken Access Control",
        target=host, source=cand.source, method=cand.method, param=cand.param,
        severity="Critical" if "credential" in str(row.get("evidence_name")) or "csv" in str(row.get("evidence_name")) else "High",
        description=description, impact=impact,
        poc_block=f"<pre><code>{esc_curl}</code></pre><p>{esc_sig}</p>",
        steps=steps, environment=environment,
    )


ALL_FINDINGS_CSS = """
:root{color-scheme:light;--bg:#f9f9f7;--surface:#fcfcfb;--text:#0b0b0b;
  --muted:#898781;--border:rgba(11,11,11,.1);--accent:#2a78d6;
  --crit:#d03b3b;--warn:#fab219;--good:#0ca30c}
@media(prefers-color-scheme:dark){:root{color-scheme:dark;--bg:#0d0d0d;
  --surface:#1a1a19;--text:#fff;--muted:#898781;--border:rgba(255,255,255,.1)}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);
  font-family:system-ui,-apple-system,"Segoe UI",sans-serif;font-size:14px;line-height:1.5}
header{background:var(--surface);border-bottom:1px solid var(--border);
  padding:18px 28px}h1{margin:0;font-size:18px;letter-spacing:.04em}
header .sub{color:var(--muted);font-size:12px;margin-top:2px}
main{max-width:1000px;margin:0 auto;padding:20px 24px 60px}
.stats{color:var(--muted);font-size:12px;margin-bottom:14px}
.card{background:var(--surface);border:1px solid var(--border);border-radius:8px;
  padding:16px 18px;margin-bottom:14px}
.head{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px}
.title{font-weight:650;font-size:14px;word-break:break-all;margin:4px 0 2px}
.meta{color:var(--muted);font-size:12px;margin-bottom:6px}
code{background:var(--bg);padding:1px 6px;border-radius:4px;font-size:12px}
.badge{display:inline-flex;padding:2px 8px;border-radius:4px;font-size:10.5px;
  font-weight:700;text-transform:uppercase;background:rgba(12,163,12,.14);color:var(--good)}
.badge.ev{background:rgba(42,120,214,.14);color:var(--accent)}
.payload{background:var(--bg);border:1px solid var(--border);border-radius:6px;
  padding:8px 10px;font-size:12px;overflow-x:auto;white-space:pre-wrap;
  word-break:break-all;margin:6px 0}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0}
.btn{display:inline-block;padding:6px 12px;border-radius:6px;border:1px solid var(--border);
  text-decoration:none;color:var(--text);font-size:12.5px}
.btn.primary{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
.empty{color:var(--muted);font-style:italic}
"""


def build_all_findings_html(root: Path, rows: list[dict]) -> str:
    confirmed = [r for r in rows if r.get("confirmed")]
    cards: list[str] = []
    for r in confirmed:
        actions = []
        if r.get("poc_url"):
            actions.append(
                f'<a class="btn primary" href="{html.escape(r["poc_url"], quote=True)}" '
                f'target="_blank" rel="noopener">Open PoC URL &rarr;</a>')
        if r.get("poc_html"):
            parts = str(r["poc_html"]).replace("\\", "/").split("/")
            rel = "/".join(parts[-2:]) if len(parts) >= 2 else parts[-1]
            actions.append(f'<a class="btn" href="{html.escape(rel, quote=True)}">PoC page</a>')
        tech = html.escape(str(r.get("technique") or ""))
        ev = html.escape(str(r.get("evidence_name") or ""))
        cards.append(f"""
  <div class="card">
    <div class="head">
      <span class="badge">confirmed</span>
      <span class="badge ev">{tech}</span>
    </div>
    <div class="title">{html.escape(r.get("method", ""))} {html.escape(r.get("url", ""))}</div>
    <div class="meta">parameter <code>{html.escape(str(r.get("param", "")))}</code>
      &middot; source {html.escape(str(r.get("source", "")))} &middot; {ev}</div>
    <div class="payload"><code>{html.escape(str(r.get("evidence_payload") or ""))}</code></div>
    <div class="payload"><code>{html.escape(str(r.get("evidence_signature") or ""))}</code></div>
    <div class="payload"><code>{html.escape(str(r.get("poc_curl") or ""))}</code></div>
    <div class="actions">{"".join(actions)}</div>
  </div>""")
    body = "".join(cards) if cards else '<div class="empty">no confirmed IDOR/access-control findings</div>'
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>UNDERTOW — confirmed IDOR / access-control findings</title>
<style>{ALL_FINDINGS_CSS}</style></head>
<body>
<header><h1>UNDERTOW — confirmed IDOR / broken access control findings</h1>
<div class="sub">{html.escape(str(root))}</div></header>
<main>
<div class="stats">{len(confirmed)} confirmed finding(s) of {len(rows)} candidate(s) tested</div>
{body}
</main></body></html>
"""


def _safe_text(s: str) -> str:
    return "".join(c if c in ("\n", "\t") or ord(c) >= 32 else f"\\x{ord(c):02x}" for c in s)


# --------------------------------------------------------------- main

def main() -> int:
    ap = argparse.ArgumentParser(prog="verify/idor.py", description=__doc__.splitlines()[0])
    ap.add_argument("engagement_folder")
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--delay", type=float, default=0.2)
    ap.add_argument("--max-candidates", type=int, default=150)
    ap.add_argument("--cookie", metavar="COOKIE",
                     help="session Cookie header value for the authenticated object-swap tier "
                          "(e.g. 'northstar_auth=demo.customer')")
    ap.add_argument("--header", action="append", metavar="NAME:VALUE",
                     help="extra request header for the authenticated tier (repeatable)")
    args = ap.parse_args()

    root = Path(args.engagement_folder).resolve()
    if not root.is_dir():
        print(f"error: {root} is not a directory", file=sys.stderr)
        return 1

    print("[!] verify/idor.py sends live authorization probes at in-scope hosts.")
    print("[!] Confirm this engagement's authorization covers active exploitation")
    print("[!] testing, not just recon, before continuing.\n")

    hosts = common.inscope_hosts(root)
    anon = common.build_session()
    auth = common.build_session(args.cookie, args.header) if (args.cookie or args.header) else None
    if auth is not None:
        print("[*] authenticated tier enabled (--cookie/--header supplied)")

    candidates = common.load_candidates(root, "idor", hosts)
    if len(candidates) > args.max_candidates:
        print(f"[*] {len(candidates)} candidates found, capping at --max-candidates "
              f"{args.max_candidates}")
        candidates = candidates[: args.max_candidates]
    else:
        print(f"[*] {len(candidates)} candidate(s) in the unauth candidate pool")

    report_rows: list[dict] = []
    finding_index = 0
    pool = new_pool()

    def _add_confirmed(cand_url, cand_param, method, source, result):
        nonlocal finding_index
        finding_index += 1
        host = urlsplit(cand_url).hostname or cand_url
        finding_dir = common.finding_folder(root, "idor", finding_index, host, cand_param or "endpoint")
        authenticated = result["technique"] == "authenticated_object_swap"
        curl = f"curl -sk {shlex.quote(result['probe_url'])}"
        if authenticated:
            curl = f"curl -sk -b '<session-cookie>' {shlex.quote(result['probe_url'])}"
        row = {
            "url": cand_url, "param": cand_param, "method": method, "source": source,
            "confirmed": True, "verdict": result["verdict"],
            "technique": result["technique"], "evidence_name": result["evidence_name"],
            "evidence_payload": result["evidence_payload"],
            "evidence_signature": result["evidence_signature"],
            "poc_curl": curl, "poc_url": result["probe_url"],
            "screenshot": None, "poc_html": None,
            "attempts": result.get("attempts", []),
        }
        stub = common.Candidate(url=cand_url, param=cand_param or "(endpoint)",
                                method=method, source=source)
        poc_path = finding_dir / "poc.html"
        poc_path.write_text(build_poc_html(stub, row, result["probe_url"]), encoding="utf-8")
        row["poc_html"] = str(poc_path.relative_to(root)).replace("\\", "/")
        return row

    # ---- unauthenticated phase: endpoint exposure + value pool harvest
    endpoints = collect_endpoints(candidates, root, hosts)
    print(f"[*] unauthenticated endpoint checks: {len(endpoints)} endpoint(s)")
    for base in endpoints:
        check = run_endpoint_check(anon, base, args.timeout, args.delay, pool)
        analysis = check.get("analysis")
        if not analysis:
            continue
        result = {
            "verdict": "confirmed_access_control", "technique": "unauthenticated_exposure",
            "evidence_name": analysis["evidence_name"],
            "evidence_payload": "unauthenticated GET " + base,
            "evidence_signature": analysis["detail"],
            "probe_url": base, "attempts": [{"status": check.get("status")}],
        }
        row = _add_confirmed(base, "(endpoint)", "GET", "endpoint-probe", result)
        report_rows.append(row)
        print(f"    [endpoint] CONFIRMED exposure on {base}: {analysis['detail']}")
        print(f"       PoC: {row['poc_curl']}")

    # ---- unauthenticated phase: object-swap / selector value probes
    for cand in candidates:
        if cand.method != "GET":
            continue
        if AUTH_PATH_RE.search(urlsplit(cand.url).path or "/"):
            continue
        if not (OBJECT_PARAM_RE.match(cand.param) or SELECTOR_PARAM_RE.match(cand.param)):
            continue
        try:
            result = run_unauth_swap(anon, cand, hosts, pool, args.timeout, args.delay)
        except Exception as exc:  # noqa: BLE001
            result = {"error": f"{type(exc).__name__}: {exc}", "attempts": []}
        print(f"[swap] {cand.url[:100]} param={cand.param} (source: {cand.source})")
        if result.get("error"):
            print(f"    -> request error: {result['error']}")
            report_rows.append({
                "url": cand.url, "param": cand.param, "method": cand.method,
                "source": cand.source, "confirmed": False, "verdict": "request_error",
                "technique": "unauthenticated_object_swap", "error": result["error"],
            })
            continue
        if result.get("confirmed"):
            row = _add_confirmed(cand.url, cand.param, cand.method, cand.source, result)
            report_rows.append(row)
            print(f"    -> CONFIRMED ({result['technique']}, {result['evidence_name']}): "
                  f"{result['evidence_signature']}")
            print(f"       PoC: {row['poc_curl']}")
            print(f"       PoC page: {row['poc_html']}")
        else:
            report_rows.append({
                "url": cand.url, "param": cand.param, "method": cand.method,
                "source": cand.source, "confirmed": False,
                "verdict": result.get("verdict") or "no_signal",
                "technique": "unauthenticated_object_swap",
                "attempts": result.get("attempts", []),
            })
            print(f"    -> verdict: {result.get('verdict') or 'no_signal'}")

    # ---- authenticated phase (only with operator-supplied session)
    if auth is not None:
        auth_cands, fetched = auth_crawl(auth, root, hosts, args.timeout)
        print(f"[*] authenticated crawl fetched {fetched} page(s), found "
              f"{len(auth_cands)} parameterized auth-area candidate(s)")
        for cand in auth_cands:
            if not (OBJECT_PARAM_RE.match(cand.param) or SELECTOR_PARAM_RE.match(cand.param)):
                continue
            print(f"[auth] {cand.url[:100]} param={cand.param} (source: {cand.source})")
            try:
                result = run_auth_candidate(auth, cand, hosts, pool,
                                            args.timeout, args.delay)
            except Exception as exc:  # noqa: BLE001
                result = {"error": f"{type(exc).__name__}: {exc}", "attempts": []}
            if result.get("error"):
                print(f"    -> request error: {result['error']}")
                report_rows.append({
                    "url": cand.url, "param": cand.param, "method": cand.method,
                    "source": cand.source, "confirmed": False, "verdict": "request_error",
                    "technique": "authenticated_object_swap", "error": result["error"],
                })
                continue
            if result.get("confirmed"):
                row = _add_confirmed(cand.url, cand.param, cand.method, cand.source, result)
                report_rows.append(row)
                print(f"    -> CONFIRMED ({result['variant']}, {result['evidence_name']}): "
                      f"{result['evidence_signature']}")
                print(f"       PoC: {row['poc_curl']}")
                print(f"       PoC page: {row['poc_html']}")
            else:
                report_rows.append({
                    "url": cand.url, "param": cand.param, "method": cand.method,
                    "source": cand.source, "confirmed": False,
                    "verdict": result.get("verdict") or "no_signal",
                    "technique": "authenticated_object_swap",
                    "review_reason": result.get("review_reason"),
                    "attempts": result.get("attempts", []),
                })
                print(f"    -> verdict: {result.get('verdict') or 'no_signal'}"
                      + (f" ({result['review_reason']})" if result.get("review_reason") else ""))

    out_dir = root / "Loot" / "verification" / "idor"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_json = out_dir / "idor_verification.json"
    out_txt = out_dir / "idor_verification.txt"
    all_html = out_dir / "all_findings.html"
    out_json.write_text(json.dumps(report_rows, indent=2), encoding="utf-8")
    all_html.write_text(build_all_findings_html(root, report_rows), encoding="utf-8")

    lines = [
        "UNDERTOW verify/idor.py -- IDOR / broken-access-control verification",
        f"engagement: {root}",
        f"rows: {len(report_rows)} | confirmed: "
        f"{sum(1 for r in report_rows if r.get('confirmed'))}",
        "",
        "Verdicts: confirmed_access_control (unauthenticated sensitive structured-data "
        "exposure, distinct sensitive objects read via object-reference swap, or an "
        "authenticated cross-owner object swap with identity/self-listing proof) | "
        "no_signal | needs_manual_review (authenticated swap returned distinct content; "
        "verify ownership with a second account) | request_error.",
        "=" * 70,
        "",
    ]
    for row in report_rows:
        lines.append(f"URL: {row['url']}")
        lines.append(f"  param={row['param']} method={row['method']} source={row['source']}")
        if row.get("error"):
            lines.append(f"  ERROR: {_safe_text(row['error'])}")
            lines.append("")
            continue
        lines.append(f"  verdict: {row['verdict']} ({row.get('technique')})")
        if row.get("review_reason"):
            lines.append(f"  review reason: {row['review_reason']}")
        if row.get("confirmed"):
            lines.append(f"  CONFIRMED ({row['evidence_name']}): "
                         f"{_safe_text(str(row.get('evidence_payload')))}")
            lines.append(f"  evidence: {_safe_text(str(row.get('evidence_signature')))}")
            lines.append(f"  PoC: {row['poc_curl']}")
            if row.get("poc_url"):
                lines.append(f"  one-click PoC URL: {row['poc_url']}")
            if row.get("poc_html"):
                lines.append(f"  standalone PoC page: {row['poc_html']}")
        for a in row.get("attempts", []):
            if "error" in a:
                lines.append(f"    [{a.get('value', '?')}] request error: "
                             f"{_safe_text(a['error'])}")
                continue
            lines.append(f"    [{a.get('value', '?')}] status={a.get('status')} "
                         f"len={a.get('length')} sensitive={a.get('sensitive')}")
        lines.append("")

    out_txt.write_text("\n".join(lines), encoding="utf-8")
    print(f"\nwrote {out_txt}")
    print(f"wrote {out_json}")
    print(f"wrote {all_html}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
