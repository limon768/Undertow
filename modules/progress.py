"""Animated progress display for the UNDERTOW pipeline.

One line is redrawn in place by a daemon thread: a completed-stage bar, the
number of stages done, the current stage name, a braille spinner and a live
elapsed clock — e.g.

    [███░░░░░░░] 3/11  Stage 4 — port+service scanning  ⠹ 00:42

The point is confidence that a long-running tool (nuclei's 9-minute floor,
ffuf against the bundled wordlist, nikto's full battery) is alive and not
hung: if the spinner turns and the clock climbs, the process is working.
When the clock holds at or past the --timeout value on one stage, the user
knows to re-media a hung state and can ctrl-c with an idea of where.

Pure stdlib, intentionally: `rich` is not in requirements.txt and a hang
display shouldn't add a dependency. Rendering is disabled entirely when
stdout is not a TTY (piped results, CI, tee'd logs) so redraw bytes never
pollute captured output; a single plain progress line is emitted instead.
"""
from __future__ import annotations

import shutil
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from typing import Iterator

FRAMES = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"
FILL, EMPTY = "█", "░"
REFRESH_SECONDS = 0.1


def _fmt_clock(seconds: float) -> str:
    sec = int(seconds)
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h}:{m:02d}:{s:02d}" if h else f"{m:02d}:{s:02d}"


# ---------------------------------------------- current-tool instrumentation

_current_lock = threading.Lock()
_current: tuple[str, str] = ("", "")  # (tool, detail)
_instrumented = False


def _set_current(tool: str, detail: str) -> None:
    global _current
    with _current_lock:
        _current = (tool, detail)


def current() -> tuple[str, str]:
    with _current_lock:
        return _current


def _clear_current() -> None:
    global _current
    with _current_lock:
        _current = ("", "")


def _extract_detail(args: tuple) -> str:
    """Best-effort target display. The first http(s):// argument's host part is
    what every URL-taking tool in the pipeline carries (ffuf -u, httpx -u,
    katana -u, nikto -h ...); positional-target tools just show the tool name."""
    try:
        argv = args[0]
        if not isinstance(argv, (list, tuple)):
            return ""
        for tok in argv[1:]:
            if not isinstance(tok, str):
                continue
            low = tok.lower()
            if low.startswith(("http://", "https://")):
                rest = tok.split("://", 1)[1]
                return rest.split("/", 1)[0].split("?", 1)[0]
    except Exception:
        pass
    return ""


def instrument_subprocess() -> None:
    """Announce every subprocess.run as the spinner's current tool, centrally.

    Every stage module launches tools through module-attribute lookup
    (`subprocess.run(...)`), so patching the attribute once — instead of
    editing ~76 call sites across 9 modules — covers all of them *and* any
    future tool block, plus runner.run_tool transparently. argv[0]'s basename
    gives the tool name; the first http(s):// token gives the target.
    Idempotent; announcement failures must never affect the pipeline.
    """
    global _instrumented
    if _instrumented:
        return
    _instrumented = True
    real_run = subprocess.run

    def run(*args, **kwargs):
        try:
            argv = args[0]
            if isinstance(argv, (list, tuple)) and argv and isinstance(argv[0], str):
                tool = argv[0].rsplit("/", 1)[-1]
                _set_current(tool, _extract_detail(args))
        except Exception:
            pass
        return real_run(*args, **kwargs)

    subprocess.run = run


class PipelineProgress:
    """Stage-level animated progress for the 11-stage pipeline.

    Usage: `with progress.stage("Stage 5 — ..."):` around each stage call in
    run_pipeline(). Not reentrant — stages run strictly one at a time.
    """

    REFRESH = REFRESH_SECONDS

    def __init__(self, total_stages: int, stream=None) -> None:
        self.stream = stream or sys.stdout
        self.total = total_stages
        self.done = 0
        self._t0 = time.monotonic()
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self._label = ""
        self._stage_t0 = time.monotonic()
        self._last_len = 0
        # TTY-only by design: '\r' redraw bytes are garbage if captured to a
        # file, and there is no sane progress rendering without a rewriteable
        # cursor anyway.
        self.enabled = bool(
            getattr(self.stream, "isatty", lambda: False)()
        )

    # ------------------------------------------------------------ rendering

    def _render_line(self, frame: int) -> str:
        bar = FILL * self.done + EMPTY * (self.total - self.done)
        elapsed = _fmt_clock(time.monotonic() - self._stage_t0)
        tool, detail = current()
        tail = f" · {tool} {detail}" if tool else ""
        line = (
            f" [{bar}] {self.done}/{self.total}  {self._label}  "
            f"{FRAMES[frame % len(FRAMES)]} {elapsed}{tail}"
        )
        return line[: max(shutil.get_terminal_size((80, 24)).columns - 1, 40)]

    def _spin(self) -> None:
        frame = 0
        while not self._stop_evt.wait(self.REFRESH):
            with self._lock:
                line = self._render_line(frame)
                self._last_len = len(line)
                self._write(line)
                frame += 1

    def _write(self, text: str) -> None:
        try:
            self.stream.write(f"\r{text}")
            self.stream.flush()
        except OSError:
            self.enabled = False

    def _clear(self) -> None:
        if not self.enabled:
            return
        with self._lock:
            self._write(" " * self._last_len)

    # ------------------------------------------------------------- lifecycle

    def start_stage(self, label: str) -> None:
        self._label = label
        self._stage_t0 = time.monotonic()
        _clear_current()
        if not self.enabled:
            # Plain line so non-interactive logs still show where a run hangs.
            self.stream.write(f"[*] stage {self.done + 1}/{self.total}: {label}\n")
            self.stream.flush()
            return
        self._stop_evt.clear()
        self._thread = threading.Thread(target=self._spin, daemon=True)
        self._thread.start()

    def end_stage(self) -> None:
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=1)
            self._thread = None
        self._clear()
        _clear_current()
        self.done += 1

    @contextmanager
    def stage(self, label: str) -> Iterator[None]:
        """Mark one pipeline stage's duration; the spinner runs for its body."""
        self.start_stage(label)
        try:
            yield
        finally:
            self.end_stage()

    def summary(self) -> str:
        return f"{self.done}/{self.total} stage(s) in {_fmt_clock(time.monotonic() - self._t0)}"

    def instrument_subprocess(self) -> None:
        """Show the currently-launching tool inside the spinner line."""
        instrument_subprocess()
