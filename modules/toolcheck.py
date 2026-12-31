import os
import shutil
import subprocess
import sys
import tempfile
import importlib
from pathlib import Path

from . import runner
from .parameters import GF_CATEGORIES

TOOLS_DIR = Path(__file__).parent.parent / "tools"
INSTALL_LOG = Path(__file__).parent.parent / "install.log"
SUBSCRAPER_DIR = TOOLS_DIR / "subscraper"
SUBSCRAPER_PY = SUBSCRAPER_DIR / "subscraper.py"
VENV_PYTHON = Path(__file__).parent.parent / ".venv" / "bin" / "python"
REQUIREMENTS_FILE = Path(__file__).parent.parent / "requirements.txt"

# The repo's own Python dependencies (requirements.txt). Wheels are small and
# need no sudo (unlike the apt/go tools), so Stage 0 installs them
# automatically when missing — they're imported deep in the pipeline (Stage 1
# dns.resolver, Stage 6 requests, Stage 11 Jinja2) and a missing one crashing
# Stage 11 after an hours-long run is expensive.
PYTHON_DEPS = {
    "requests": "requests",
    "dnspython": "dns",
    "Jinja2": "jinja2",
}

# Stage 0 dependency registry. Each tool declares how it *can* be auto-installed;
# tools with no installer (e.g. private/custom scripts) are flagged manual-only.
TOOLS = {
    "subfinder":  {"install": ("go", "github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest")},
    "httpx":      {"install": ("go", "github.com/projectdiscovery/httpx/cmd/httpx@latest")},
    "whatweb":    {"install": ("apt", "whatweb"), "note": "Stage 2 passive fingerprinting (-a 1), merged into subdomain/framework_map.txt"},
    "grepcidr":   {"install": ("apt", "grepcidr")},
    "cariddi":    {"install": ("go", "github.com/edoardottt/cariddi/cmd/cariddi@latest")},
    "whois":      {"install": ("apt", "whois")},
    "nmap":       {"install": ("apt", "nmap")},
    "wpscan":     {"install": ("apt", "wpscan")},
    "eyewitness": {"install": ("apt", "eyewitness")},
    "gobuster":   {"install": ("apt", "gobuster")},
    "ffuf":       {"install": ("apt", "ffuf")},
    "smap":       {"install": ("go", "github.com/s0md3v/smap/cmd/smap@latest")},
    "naabu":      {"install": ("go", "github.com/projectdiscovery/naabu/v2/cmd/naabu@latest")},
    "dnsx":       {"install": ("go", "github.com/projectdiscovery/dnsx/cmd/dnsx@latest")},
    "shodan":     {"install": None, "note": "pip-installed `shodan` CLI, needs `shodan init <API key>` run manually once"},
    "katana":     {"install": ("go", "github.com/projectdiscovery/katana/cmd/katana@latest")},
    "gau":        {"install": ("go", "github.com/lc/gau/v2/cmd/gau@latest")},
    "github-subdomains": {
        "install": ("go", "github.com/gwen001/github-subdomains@latest"),
        "note": "optional Stage 1 passive source, needs GITHUB_TOKEN in .undertow.config "
                "(or --github-token)",
    },
    "gf":         {
        "install": ("go", "github.com/tomnomnom/gf@latest"),
        "note": "the binary ships with zero patterns, see gf-patterns",
    },
    "gf-patterns": {"install": ("data", None), "note": "rerun --check-tools --install to fetch them (github.com/1ndianl33t/Gf-Patterns)"},
    "wpscan-db":   {"install": ("data", None), "note": "WPScan cannot scan without it — rerun --check-tools --install"},
    "x8":         {"install": ("cargo", "x8"), "note": "Stage 6b parameter discovery (preferred over arjun — robust on 4xx/redirect responses)"},
    "arjun":      {"install": ("pipx", "arjun"), "note": "fallback for Stage 6b parameter discovery when x8 is absent"},
    "jsleak":     {"install": ("go", "github.com/channyein1337/jsleak@latest")},
    "trufflehog": {"install": ("apt", "trufflehog")},
    "nuclei":     {"install": ("go", "github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest")},
    "semgrep":    {"install": ("pipx", "semgrep"), "note": "opt-in, Stage 6 --js-semgrep only — weak fit for minified JS"},
    "js-beautify": {"install": ("pipx", "jsbeautifier"), "note": "Stage 6 fallback for minified JS with no recoverable source map"},
    "cloud_enum":  {"install": ("apt", "cloud-enum")},
    "testssl.sh":  {"install": ("apt", "testssl.sh"), "note": "Kali/Debian: apt install testssl.sh — other distros: clone drwetter/testssl.sh and symlink into PATH"},
    "ssh-audit":   {"install": ("pipx", "ssh-audit")},
    "sslscan":     {"install": ("apt", "sslscan")},
    "ike-scan":    {"install": ("apt", "ike-scan")},
    "subzy":       {"install": ("go", "github.com/PentestPad/subzy@latest")},
    "socialhunter": {"install": ("go", "github.com/utkusen/socialhunter@latest")},
    "nikto":       {"install": ("apt", "nikto")},
    "subscraper": {"install": ("git", "https://github.com/m8sec/subscraper"), "note": "cloned into tools/subscraper, deps in .venv"},
}


_failures: dict[str, str] = {}  # tool -> last error line, for the summary
_current = ""
_apt_updated = False


def _quiet(argv: list[str], timeout: int) -> bool:
    """Run an installer without flooding the console; full output goes to
    install.log. sudo still asks for its password on the terminal."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, errors="replace",
                              timeout=timeout, env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
        output, ok = (proc.stdout or "") + (proc.stderr or ""), proc.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
        output, ok = str(exc), False
    with INSTALL_LOG.open("a", encoding="utf-8") as log:
        log.write(f"$ {' '.join(argv)}\n{output}\n")
    if not ok:
        lines = [ln.strip() for ln in output.splitlines() if ln.strip()]
        errors = [ln for ln in lines if ln.startswith("E:")]
        _failures[_current] = (errors or lines or ["no output"])[-1][:200]
    return ok


def _pip_install(requirements: Path) -> bool:
    # First attempt plain; Kali/Fedora mark the system interpreter as externally
    # managed (PEP 668) — retry with the flag that explicitly permits project
    # deps there. Both attempts capture output so the system banner doesn't
    # splash the console.
    for extra in ([], ["--break-system-packages"]):
        try:
            subprocess.run(
                [sys.executable, "-m", "pip", "install", "-q", "-r",
                 str(requirements), *extra],
                check=True, timeout=300, capture_output=True,
            )
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, FileNotFoundError):
            continue
    return False


def ensure_python_deps(check_only: bool = False) -> bool:
    """Stage 0's Python-dep half: import-check every requirements.txt entry in
    the running interpreter and pip-install whatever is missing (automatic —
    no sudo, project-scoped wheels). Returns True iff all deps are importable.
    check_only=True reports and hints without touching pip (for
    --check-tools without --install)."""
    missing = [(name, module) for name, module in PYTHON_DEPS.items()
               if not _dep_importable(module)]
    if not missing:
        print(f"  [OK]         python deps ({', '.join(PYTHON_DEPS)})")
        return True
    for name, _ in missing:
        print(f"  [MISSING]    {name}")
    if check_only:
        print("  [HINT]       pip install -r requirements.txt (or rerun with --install)")
        return False
    if _pip_install(REQUIREMENTS_FILE) and all(_dep_importable(m) for _, m in missing):
        print("  [INSTALLED]  requirements.txt")
        return True
    print("  [FAILED]     pip install -r requirements.txt — install manually; the pipeline imports these")
    return False


def _dep_importable(module: str) -> bool:
    try:
        importlib.import_module(module)
        return True
    except ImportError:
        return False


def subscraper_available() -> bool:
    return SUBSCRAPER_PY.exists() and VENV_PYTHON.exists()


def _ensure_venv() -> bool:
    venv_dir = VENV_PYTHON.parent.parent
    if VENV_PYTHON.exists():
        return True
    try:
        subprocess.run(["python3", "-m", "venv", str(venv_dir)], check=True, timeout=60)
        return True
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return False


def _install_cloned_py_tool(repo_url: str, dest_dir: Path, requirements_name: str = "requirements.txt") -> bool:
    """Shared clone-into-tools/+shared-venv pattern (subscraper is its only
    current user — crosslinked/bridgekeeper were dropped with Stage 10's
    removal but the helper is generalized in case a future OSINT-style tool
    comes back). Small single-file-ish Python repo with its own
    requirements.txt, not pip-installable system-wide (Kali blocks that) and
    not substantial enough to warrant its own venv.
    """
    if not dest_dir.exists() and not _quiet(["git", "clone", "--depth", "1", repo_url, str(dest_dir)], 120):
        return False

    if not _ensure_venv():
        return False

    req_file = dest_dir / requirements_name
    if req_file.exists():
        return _quiet([str(VENV_PYTHON), "-m", "pip", "install", "-q", "-r", str(req_file)], 180)
    return True


def _install_subscraper() -> bool:
    ok = _install_cloned_py_tool("https://github.com/m8sec/subscraper", SUBSCRAPER_DIR)
    return ok and subscraper_available()


def _install_apt(package: str) -> bool:
    # A stale package list makes downloads fail on a rolling distro.
    global _apt_updated
    if not _apt_updated:
        _apt_updated = True
        print("  ... refreshing the apt package list")
        _quiet(["sudo", "apt-get", "update"], 600)
    return _quiet(["sudo", "apt-get", "install", "-y", package], 900)


def _install_go(module: str) -> bool:
    if not shutil.which("go"):
        _failures[_current] = "go is not installed"
        return False
    return _quiet(["go", "install", module], 900)


def _install_pipx(package: str) -> bool:
    if not shutil.which("pipx"):
        _failures[_current] = "pipx is not installed"
        return False
    return _quiet(["pipx", "install", package], 600)


def _install_cargo(package: str) -> bool:
    if not shutil.which("cargo"):
        _failures[_current] = "cargo (Rust) is not installed"
        return False
    return _quiet(["cargo", "install", package], 900)


def add_user_bin_dirs() -> None:
    """go, pipx and cargo install into per-user folders that are often not on
    PATH, which would make installed tools look missing."""
    paths = os.environ.get("PATH", "").split(os.pathsep)
    extra = [str(Path.home() / d) for d in ("go/bin", ".local/bin", ".cargo/bin")]
    os.environ["PATH"] = os.pathsep.join(paths + [d for d in extra if d not in paths])


# ------------------------------------------------- data the tools need to work

GF_PATTERNS_REPO = "https://github.com/1ndianl33t/Gf-Patterns"


def _gf_dir() -> Path:
    """Same lookup order as gf itself."""
    config = Path.home() / ".config" / "gf"
    return config if config.is_dir() else Path.home() / ".gf"


def _gf_patterns_present() -> bool:
    return all((_gf_dir() / f"{c}.json").is_file() for c in GF_CATEGORIES)


def _install_gf_patterns() -> bool:
    """Adds missing pattern files only; existing ones may be hand-edited."""
    with tempfile.TemporaryDirectory(prefix="undertow_gf_") as tmp:
        if not _quiet(["git", "clone", "--depth", "1", GF_PATTERNS_REPO, tmp], 120):
            return False
        dest = _gf_dir()
        dest.mkdir(parents=True, exist_ok=True)
        for pattern in Path(tmp).glob("*.json"):
            if not (dest / pattern.name).exists():
                shutil.copy(pattern, dest / pattern.name)
    return _gf_patterns_present()


def _wpscan_db_present() -> bool:
    cache = Path(os.environ.get("XDG_CACHE_HOME") or Path.home() / ".cache")
    return any(
        all((db / f).is_file() for f in ("metadata.json", "wp_fingerprints.json"))
        for db in (Path.home() / ".wpscan" / "db", cache / "wpscan" / "db")
    )


def _update_wpscan_db() -> bool:
    if not shutil.which("wpscan"):
        return False
    return _quiet(["wpscan", "--update"], 600)


def _present(name: str) -> bool:
    if name == "httpx":  # a same-named Python CLI must not count
        runner._httpx_bin.clear()
        return runner.httpx_bin() is not None
    if name == "testssl.sh":
        return runner.testssl_bin() is not None
    return shutil.which(name) is not None


def check_tools(names: list, auto_install: bool = False) -> dict:
    global _current, _apt_updated
    status = {}
    _failures.clear()
    _apt_updated = False
    if auto_install:
        INSTALL_LOG.write_text("", encoding="utf-8")
    for name in names:
        _current = name
        tool = TOOLS.get(name)
        if tool is None:
            status[name] = "unknown"
            continue

        if name in ("subscraper",):
            available_fn, install_fn = {
                "subscraper": (subscraper_available, _install_subscraper),
            }[name]
            if available_fn():
                status[name] = "found"
            elif auto_install and (print(f"  ... installing {name}") or install_fn()):
                status[name] = "installed"
            elif auto_install:
                status[name] = "failed"
            else:
                status[name] = "missing"
            continue

        if name == "gf-patterns":
            if _gf_patterns_present():
                status[name] = "found"
            elif auto_install:
                print(f"  ... fetching {name}")
                status[name] = "installed" if _install_gf_patterns() else "failed"
            else:
                status[name] = "missing"
            continue

        if name == "wpscan-db":
            # --install also refreshes an existing database, it goes stale
            if auto_install:
                print("  ... updating the WPScan database")
            if auto_install and _update_wpscan_db():
                status[name] = "installed"
            elif _wpscan_db_present():
                status[name] = "found"
            else:
                status[name] = "failed" if auto_install else "missing"
            continue

        if _present(name):
            status[name] = "found"
            continue

        if not auto_install:
            status[name] = "missing"
            continue

        if tool["install"] is None:
            status[name] = "manual"
            continue

        print(f"  ... installing {name}")
        method, target = tool["install"]
        installers = {"apt": _install_apt, "go": _install_go, "pipx": _install_pipx,
                      "cargo": _install_cargo}
        installed = installers[method](target)
        if installed and _present(name):
            status[name] = "installed"
        else:
            status[name] = "failed"

    return status


def print_status(status: dict):
    print("\nSummary:")
    icons = {
        "found": "[OK]",
        "installed": "[INSTALLED]",
        "missing": "[MISSING]",
        "failed": "[FAILED]",
        "manual": "[MANUAL]",
        "unknown": "[UNKNOWN]",
    }
    for name, state in status.items():
        note = TOOLS.get(name, {}).get("note", "")
        line = f"  {icons.get(state, '[?]'):<12} {name}"
        if state in ("manual", "missing", "failed") and note:
            line += f" — {note}"
        print(line)
        if state == "failed" and name in _failures:
            print(f"{'':15}error: {_failures[name]}")
    if "failed" in status.values():
        print(f"  Full installer output: {INSTALL_LOG}")
