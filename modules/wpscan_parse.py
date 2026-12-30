"""Parser for WPScan's `--format cli-no-color` output.

Shared by Stage 10 grading and Stage 11 reporting so both read
wpscan/<host>.txt the same way.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

CORE_RE = re.compile(r"^\[\+\] WordPress version (\S+) identified \(([^,)]+)")
THEME_IN_USE_RE = re.compile(r"^\[\+\] WordPress theme in use: (\S+)")
SECTION_RE = re.compile(r"^\[i\] (Plugin|Theme|User)\(s\) Identified")
VERSION_RE = re.compile(r"^\| Version: (\S+)")
VULN_RE = re.compile(r"^\| \[!\] Title: (.+)")
OUTDATED_RE = re.compile(r"^\| \[!\] The version is out of date, the latest version is (\S+)")
DIR_LISTING_RE = re.compile(r"^\| \[!\] Directory listing is enabled")
# Trailers printed after the enumeration sections, not enumerated items.
END_PREFIXES = ("[+] Finished", "[+] WPScan DB API")


@dataclass
class Item:
    kind: str                 # "core" | "plugin" | "theme"
    name: str
    version: str = "?"
    status: str = ""          # core only: Insecure / Outdated / Latest
    latest: str = ""          # set when WPScan reports the version out of date
    directory_listing: bool = False
    vulns: list[str] = field(default_factory=list)


@dataclass
class Report:
    items: list[Item] = field(default_factory=list)
    users: list[str] = field(default_factory=list)


def parse(lines: list[str]) -> Report:
    report = Report()
    section = ""
    item: Item | None = None

    def add(new: Item) -> Item:
        report.items.append(new)
        return new

    for raw in lines:
        line = raw.strip()
        if line.startswith("|"):
            if item is None:
                continue
            if m := VERSION_RE.match(line):
                item.version = m.group(1)
            elif m := VULN_RE.match(line):
                item.vulns.append(m.group(1).strip())
            elif m := OUTDATED_RE.match(line):
                item.latest = m.group(1)
            elif DIR_LISTING_RE.match(line):
                item.directory_listing = True
            continue

        # Any non-"|" line closes the current item's detail block.
        item = None
        if m := SECTION_RE.match(line):
            section = m.group(1).lower()
        elif line.startswith("[i]") or line.startswith(END_PREFIXES):
            section = ""
        elif m := CORE_RE.match(line):
            item = add(Item("core", "WordPress Core", version=m.group(1), status=m.group(2)))
        elif m := THEME_IN_USE_RE.match(line):
            item = add(Item("theme", m.group(1)))
        elif line.startswith("[+] "):
            name = line[4:].strip()
            if section == "user":
                report.users.append(name)
            elif section in ("plugin", "theme"):
                item = add(Item(section, name))
    return report
