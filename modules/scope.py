"""Scope model + the Stage 3 hard gate for UNDERTOW.

Absolute rule 2: a host is in-scope iff
    (IP matches scope.txt CIDR/IP  OR  FQDN matches web_scope.txt suffix)
    AND NOT (matches out-of-scope.txt)
Explicit exclusion always wins. Anything matching neither scope.txt nor
web_scope.txt is implicitly out-of-scope.

The IP/CIDR match is done with the stdlib `ipaddress` module rather than shelling
out to grepcidr: the gate is security-critical and must be deterministic even on a
box where grepcidr isn't installed. grepcidr stays in the tool registry for anyone
who wants it, but it is not on the trust path here.
"""
from __future__ import annotations

import ipaddress
import re
import socket
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import runner


def _parse_networks(entries: list[str]) -> list[ipaddress._BaseNetwork]:
    nets = []
    for entry in entries:
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue  # not an IP/CIDR line (e.g. an FQDN in a mixed file)
    return nets


def _parse_suffixes(entries: list[str]) -> list[str]:
    """Normalize FQDN scope entries to base suffixes.

    `*.example.com` and `example.com` both become `example.com`, which matches the
    apex and any subdomain.
    """
    suffixes = []
    for entry in entries:
        e = entry.lower().strip().rstrip(".")
        if e.startswith("*."):
            e = e[2:]
        try:
            ipaddress.ip_network(e, strict=False)
            continue  # it's an IP/CIDR, not an FQDN suffix
        except ValueError:
            pass
        if e:
            suffixes.append(e)
    return suffixes


def _host_matches_suffix(host: str, suffixes: list[str]) -> bool:
    h = host.lower().strip().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in suffixes)


def _ip_in_networks(ip: str, nets: list[ipaddress._BaseNetwork]) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in nets)


# Last label must contain a letter, so ranges like "10.0.0.1-10.0.0.9" are not
# mistaken for hostnames.
_HOSTNAME_ENTRY_RE = re.compile(r"^(\*\.)?([a-z0-9_-]+\.)+[a-z0-9-]*[a-z][a-z0-9-]*\.?$", re.IGNORECASE)


def is_network_entry(entry: str) -> bool:
    return bool(_parse_networks([entry]))


def is_hostname_entry(entry: str) -> bool:
    return bool(_HOSTNAME_ENTRY_RE.match(entry))


def get_in_scope(get, url: str, inscope_hosts: list[str], **kwargs):
    """get(url) following redirects only while they stay on in-scope hosts.
    A redirect that leaves scope is returned unfollowed (status 3xx)."""
    for _ in range(5):
        resp = get(url, allow_redirects=False, **kwargs)
        location = resp.headers.get("Location")
        if not (300 <= resp.status_code < 400 and location):
            return resp
        url = urllib.parse.urljoin(url, location)
        if not filter_inscope_urls([url], inscope_hosts):
            return resp
    return resp


def filter_inscope_urls(urls: list[str], inscope_hosts: list[str]) -> list[str]:
    """Keep only http(s) URLs whose host is listed in INSCOPE_domain.txt.

    Exact match on purpose: a child or sibling of an in-scope host has not been
    through the Stage 3 gate and may be explicitly excluded.
    """
    allowed = {h.strip().lower().rstrip(".") for h in inscope_hosts}
    kept = set()
    for url in urls:
        try:
            parsed = urllib.parse.urlparse(url.strip())
            host = (parsed.hostname or "").rstrip(".")
        except ValueError:
            continue
        if parsed.scheme in ("http", "https") and host in allowed:
            kept.add(url.strip())
    return sorted(kept)


def _resolve(host: str) -> set[str]:
    try:
        return {info[4][0] for info in socket.getaddrinfo(host, None)}
    except (OSError, UnicodeError):
        return set()


@dataclass
class Scope:
    scope_nets: list = field(default_factory=list)
    web_suffixes: list = field(default_factory=list)
    oos_nets: list = field(default_factory=list)
    oos_suffixes: list = field(default_factory=list)

    @classmethod
    def from_engagement(cls, root: Path) -> "Scope":
        scope_lines = runner.read_lines(root / "scope.txt")
        web_lines = runner.read_lines(root / "web_scope.txt")
        oos_lines = runner.read_lines(root / "out-of-scope.txt")
        return cls(
            scope_nets=_parse_networks(scope_lines),
            web_suffixes=_parse_suffixes(web_lines),
            oos_nets=_parse_networks(oos_lines),
            oos_suffixes=_parse_suffixes(oos_lines),
        )

    def is_excluded(self, host: str, ip: str) -> bool:
        return _ip_in_networks(ip, self.oos_nets) or _host_matches_suffix(host, self.oos_suffixes)

    def split_excluded(self, hosts: list[str]) -> tuple[list[str], list[tuple[str, str]]]:
        """(hosts safe to probe, [(excluded host, ip or "-"), ...]).

        Runs before Stage 2 so excluded targets receive no traffic. Names are
        resolved only when there are IP/CIDR exclusions to check against.
        """
        ips: dict[str, set[str]] = {}
        if self.oos_nets:
            with ThreadPoolExecutor(max_workers=50) as pool:
                ips = dict(zip(hosts, pool.map(_resolve, hosts)))
        allowed, excluded = [], []
        for host in hosts:
            bad_ip = next((ip for ip in sorted(ips.get(host, ())) if _ip_in_networks(ip, self.oos_nets)), None)
            if bad_ip or _ip_in_networks(host, self.oos_nets) or _host_matches_suffix(host, self.oos_suffixes):
                excluded.append((host, bad_ip or "-"))
            else:
                allowed.append(host)
        return allowed, excluded

    def scope_ips(self, limit: int = 4096) -> tuple[list[str], list[str]]:
        """(addresses listed in scope.txt minus exclusions, ranges too large to
        expand). Names excluded in out-of-scope.txt also exclude the address
        they resolve to."""
        blocked = set()
        for name in self.oos_suffixes:
            blocked.update(_resolve(name))
        ips, skipped = set(), []
        for net in self.scope_nets:
            if net.num_addresses > limit:
                skipped.append(str(net))
                continue
            for addr in (net.hosts() if net.num_addresses > 2 else net):
                ip = str(addr)
                if ip not in blocked and not _ip_in_networks(ip, self.oos_nets):
                    ips.add(ip)
        return sorted(ips, key=ipaddress.ip_address), skipped

    def is_matched(self, host: str, ip: str) -> bool:
        return _ip_in_networks(ip, self.scope_nets) or _host_matches_suffix(host, self.web_suffixes)

    def classify(self, host: str, ip: str) -> tuple[bool, str]:
        """Return (in_scope, reason)."""
        if self.is_excluded(host, ip):
            return False, "matched out-of-scope.txt exclusion"
        if _ip_in_networks(ip, self.scope_nets):
            return True, "IP in scope.txt"
        if _host_matches_suffix(host, self.web_suffixes):
            return True, "FQDN matches web_scope.txt"
        return False, "not in scope.txt or web_scope.txt"

    @property
    def has_any(self) -> bool:
        return bool(self.scope_nets or self.web_suffixes)
