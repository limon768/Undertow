"""Token config file for UNDERTOW — keeps secrets out of shell history/`ps`.

Passing `--github-token ghp_...` etc. on the CLI puts the raw token in shell
history and in every other process's `ps aux` output for the run's duration.
Instead, tokens can be dropped into a plain KEY=VALUE file and loaded here;
CLI flags still work and take precedence, for one-off overrides.
"""
from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).parent.parent

# Looked up in the repo root itself (next to undertow.py) rather than the
# user's home dir, so the token file travels with a given checkout/engagement
# box instead of being a separate dotfile to remember.
DEFAULT_CONFIG_PATHS = [
    REPO_ROOT / ".undertow.config",
]

# Recognized keys. Add new tool tokens here as they're wired in.
KNOWN_KEYS = {"GITHUB_TOKEN", "WPSCAN_API_TOKEN"}

# Dedicated root for every engagement run folder — the repo directory is the
# tool, not a record of any engagement's data. Overridable via the
# ENGAGEMENTS_DIR key in .undertow.config or the UNDERTOW_ENGAGEMENTS_DIR
# env var (both absolute paths), e.g. to keep engagement data on a separate
# drive.
ENGAGEMENTS_DIRNAME = "engagements"
ENGAGEMENTS_DIR_KEY = "ENGAGEMENTS_DIR"
ENGAGEMENTS_DIR_ENV = "UNDERTOW_ENGAGEMENTS_DIR"


def engagements_dir() -> Path:
    """Root directory every engagement folder lives under. Env var wins,
    then .undertow.config, then the default engagements/ next to
    undertow.py. Never the CWD — runs from anywhere land in the same place."""
    env = os.environ.get(ENGAGEMENTS_DIR_ENV)
    if env:
        return Path(env).expanduser().resolve()
    value = load_config().get(ENGAGEMENTS_DIR_KEY)
    if value:
        return Path(value).expanduser().resolve()
    return REPO_ROOT / ENGAGEMENTS_DIRNAME


def load_config(path: Path | None = None) -> dict[str, str]:
    """Reads KEY=VALUE lines (# comments and blank lines ignored) from an
    explicit `path`, or the first default location that exists. Returns {}
    if nothing is found. Never logs or echoes the values it reads.
    """
    candidates = [path] if path else DEFAULT_CONFIG_PATHS
    for candidate in candidates:
        if candidate and candidate.exists():
            out: dict[str, str] = {}
            for line in candidate.read_text(errors="replace").splitlines():
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, _, val = line.partition("=")
                out[key.strip().upper()] = val.strip().strip('"').strip("'")
            return out
    return {}
