"""Shared subprocess + file helpers for UNDERTOW stage modules.

Rule 1 (one named output file per tool that actually runs) is enforced here: a
wrapper calls `have()` first and only writes the tool's output file when the tool
is actually present and runs. A missing tool is reported as skipped and leaves no
empty file behind.
"""
from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ToolResult:
    tool: str
    ran: bool
    returncode: int | None = None
    outfile: Path | None = None
    lines: int = 0
    error: str | None = None
    detail: str = ""


@dataclass
class StageResult:
    stage: str
    tools: list[ToolResult] = field(default_factory=list)
    outputs: dict[str, Path] = field(default_factory=dict)

    def add(self, result: ToolResult) -> ToolResult:
        self.tools.append(result)
        return result


_httpx_bin: list = []


def httpx_bin() -> str | None:
    """Path of ProjectDiscovery's httpx. On Kali "httpx" is the Python HTTP
    client's CLI and ProjectDiscovery's ships as httpx-toolkit."""
    if not _httpx_bin:
        found = None
        candidates = (shutil.which("httpx"), str(Path.home() / "go" / "bin" / "httpx"), shutil.which("httpx-toolkit"))
        for path in candidates:
            if not path or not shutil.which(path):
                continue
            try:
                proc = subprocess.run([path, "-version"], capture_output=True, text=True, timeout=30)
            except (OSError, subprocess.TimeoutExpired):
                continue
            if proc.returncode == 0 and "version" in (proc.stdout + proc.stderr).lower():
                found = path
                break
        _httpx_bin.append(found)
    return _httpx_bin[0]


def testssl_bin() -> str | None:
    """The Debian/Kali package installs "testssl"; upstream is "testssl.sh"."""
    return shutil.which("testssl.sh") or shutil.which("testssl")


def have(tool: str) -> bool:
    if tool == "testssl.sh":
        return testssl_bin() is not None
    if tool == "httpx":
        return httpx_bin() is not None
    return shutil.which(tool) is not None


# Some tools are legitimately slow (nuclei's CVE+DNS template sets, arjun's
# per-param probing, nikto's full check battery) and routinely blow past the
# shared --timeout default before producing any output at all.
# Rather than raising the global default for every tool, each of these gets a
# floor it's never run under even if --timeout is set lower.
SLOW_TOOL_MIN_TIMEOUT = {
    "x8": 400,
    "arjun": 400,
    "testssl.sh": 600,
    "nuclei": 900,
    "nikto": 400,
    "whatweb": 300,  # parses every alive host fully; passive but chatty
}


def effective_timeout(tool: str, timeout: int) -> int:
    return max(timeout, SLOW_TOOL_MIN_TIMEOUT.get(tool, 0))


def run_tool(
    tool: str,
    argv: list[str],
    outfile: Path | None = None,
    *,
    timeout: int = 600,
    stdin_text: str | None = None,
    input_file: Path | None = None,
    append: bool = False,
) -> ToolResult:
    """Run one external tool. Writes stdout to `outfile` only if the tool ran.

    Passing `input_file` streams that file to the process stdin.
    """
    if not have(tool):
        return ToolResult(tool=tool, ran=False, error="not installed")

    stdin_data = stdin_text
    if input_file is not None and input_file.exists():
        stdin_data = input_file.read_text(errors="replace")

    try:
        proc = subprocess.run(
            argv,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return ToolResult(tool=tool, ran=True, error=f"timeout after {timeout}s")
    except (OSError, ValueError) as exc:
        return ToolResult(tool=tool, ran=True, error=str(exc))

    stdout = proc.stdout or ""
    result = ToolResult(tool=tool, ran=True, returncode=proc.returncode)

    if outfile is not None:
        outfile.parent.mkdir(parents=True, exist_ok=True)
        mode = "a" if append else "w"
        with outfile.open(mode) as fh:
            fh.write(stdout)
        result.outfile = outfile
        result.lines = count_lines(outfile)
    else:
        result.lines = len([ln for ln in stdout.splitlines() if ln.strip()])

    if proc.returncode != 0 and not stdout.strip():
        result.error = (proc.stderr or "").strip()[:200] or f"exit {proc.returncode}"
    return result


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8-sig", errors="replace").splitlines():
        # utf-8-sig transparently drops a BOM that Windows tooling sometimes
        # leaves on the first line; without it, an anchored regex at the
        # start of line 1 silently fails to match.
        s = line.strip()
        if s and not s.startswith("#"):
            out.append(s)
    return out


def write_lines(path: Path, lines: list[str]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    # encoding pinned: findings/rationales carry UTC-8 arrows and dashes that
    # a cp1252 default codec would choke on (spotted on a Windows scratch run)
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
    return path


def count_lines(path: Path) -> int:
    if not path.exists():
        return 0
    return sum(1 for ln in path.read_text(errors="replace").splitlines() if ln.strip())


def http_session():
    """Shared requests session for the pipeline's native passive probes."""
    import requests
    return requests.Session()


def resolve_base_url(host: str, timeout: int, extra_ports: str = "") -> str | None:
    """Scheme (+ optional non-standard port) resolution for stages that need a
    real URL, not just a hostname — INSCOPE_domain.txt (Stage 3) carries
    neither, so this re-probes https then http on the bare host, then the
    same pair against each `--extra-ports` port, and returns the first base
    URL that answers with anything under 500. Same convention EyeWitness's
    --prepend-https effectively does for Stage 7, extended with port support
    so a target like `127.0.0.1:40000` (app on a non-standard port, nothing
    on 80/443) is still reachable by Stage 5/6/9 instead of silently
    probing a dead default port.
    """
    import requests

    candidates = [host]
    for port in (p.strip() for p in extra_ports.split(",") if p.strip()):
        candidates.append(f"{host}:{port}")

    for candidate in candidates:
        for scheme in ("https", "http"):
            try:
                resp = requests.head(f"{scheme}://{candidate}/", timeout=min(timeout, 10), allow_redirects=False)
                if resp.status_code < 500:
                    return f"{scheme}://{candidate}"
            except requests.RequestException:
                continue
    return None


# TimeoutExpired.stdout/.stderr are always bytes (even when the subprocess.run
# call used text=True — CPython builds the exception from raw pipes before
# decoding). All the `except TimeoutExpired: save_raw(..., exc.stdout, ...)`
# call sites therefore feed bytes into here; decode centrally so every caller
# can keep passing either str or bytes.
def _as_text(data: str | bytes | None) -> str:
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("utf-8", errors="replace")
    return data


def save_raw(engagement_root: Path, name: str, stdout: str | bytes = "", stderr: str | bytes = "") -> Path:
    """Write a tool's unmodified stdout(+stderr) to RAW/raw_<name>.txt.

    `name` should be the same base name already used for that tool's real
    Rule-1 output file (e.g. "subfinder.txt", "ffuf_host.example.com.txt"), so
    the raw copy's identity matches the processed file's identity 1:1.
    """
    raw_dir = engagement_root / "RAW"
    raw_dir.mkdir(parents=True, exist_ok=True)
    dest = raw_dir / f"raw_{name}"
    if not dest.name.endswith(".txt"):
        dest = dest.with_suffix(dest.suffix + ".txt") if dest.suffix else dest.with_name(dest.name + ".txt")
    parts = [_as_text(stdout)]
    stderr_text = _as_text(stderr)
    if stderr_text.strip():
        parts.append("\n--- stderr ---\n" + stderr_text)
    dest.write_text("".join(parts))
    return dest


def merge_dedupe(sources: list[Path], out: Path, *, extra_lines: list[str] | None = None) -> Path:
    """Union non-empty, non-comment lines from sources, sorted, into `out`.
    extra_lines adds bare strings to the union (used where a source lives in
    memory rather than in its own file — e.g. ffuf hits read back out of the
    per-tool dirbrute files, whose canonical Rule-1 home they already have)."""
    seen: set[str] = set()
    for src in sources:
        for line in read_lines(src):
            seen.add(line)
    for line in extra_lines or []:
        s = line.strip()
        if s and not s.startswith("#"):
            seen.add(s)
    return write_lines(out, sorted(seen))
