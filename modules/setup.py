from pathlib import Path

from modules import config

DIRS = [
    "dirbrute",
    "JS",
    "Loot",
    "nmap/eyewitness/screens",
    "nmap/eyewitness/source",
    "nmap/parse/hosts",
    "subdomain/eyewitness/screens",
    "subdomain/eyewitness/source",
    "wpscan",
    "MISC",
    "RAW",
]


FILES = ["Note.txt", "scope.txt", "web_scope.txt", "out-of-scope.txt"]


def create_engagement(name: str) -> Path:
    """Scaffold the engagement folder. A relative name resolves under the
    dedicated engagements root (config.engagements_dir()), never the CWD —
    an absolute path (an existing engagement being re-scaffolded by
    _archive_previous_run) is used as-is."""
    root = Path(name)
    if not root.is_absolute():
        root = config.engagements_dir() / root
    for rel_dir in DIRS:
        (root / rel_dir).mkdir(parents=True, exist_ok=True)
    for filename in FILES:
        (root / filename).touch(exist_ok=True)
    return root
