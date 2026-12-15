"""Run one analysis in a separate worker process with a time limit and memory caps.

The parsers Albireo relies on (email, HTML, Office, PDF, images, archives) are large and
handle hostile input. Each check already has its own limits; this is the outer wall. If a
crafted file makes a parser loop or allocate without end, only the worker is stopped: the
CLI reports an error and the web UI keeps serving.

- The worker is a fresh ``python -I -m albireo.worker``: nothing from the caller's
  environment or working folder is imported.
- It caps its own address space, CPU time and output size (Unix ``setrlimit``), and the
  parent kills it when the wall-clock limit passes.
- The result comes back as JSON, never pickle, so even a worker taken over by a parser
  exploit cannot run code in the parent. The parent sends its input as pickle: that
  direction is trusted (the parent wrote it).
"""

from __future__ import annotations

import json
import pickle  # nosec B403 (only data the parent wrote)
import subprocess  # nosec B404 (runs our own worker module with a fixed argument list)
import sys
import tempfile
from dataclasses import dataclass
from typing import Any

from albireo.analysis import AnalysisOptions
from albireo.core.intake import Evidence
from albireo.errors import AlbireoError, AnalysisFailed, AnalysisTimeout

DEFAULT_TIMEOUT_SECONDS = 60
DEFAULT_MEMORY_MB = 2048
MAX_OUTPUT_BYTES = 64 * 1024 * 1024  # largest real reports are a few MB


@dataclass(frozen=True, slots=True)
class SandboxLimits:
    timeout_seconds: int = DEFAULT_TIMEOUT_SECONDS
    memory_mb: int = DEFAULT_MEMORY_MB


_ERRORS: dict[str, type[AlbireoError]] = {}
# What the parent relies on; a result without these is treated as a failure.
_REPORT_KEYS = frozenset({"evidence", "verdict", "message", "signals", "iocs"})


def _error_classes(cls: type[AlbireoError] = AlbireoError) -> dict[str, type[AlbireoError]]:
    if not _ERRORS:
        stack = [cls]
        while stack:
            current = stack.pop()
            _ERRORS[current.__name__] = current
            stack.extend(current.__subclasses__())
    return _ERRORS


def _command() -> list[str]:
    return [sys.executable, "-I", "-m", "albireo.worker"]


def run_analysis(
    data: bytes,
    evidence: Evidence,
    options: AnalysisOptions,
    limits: SandboxLimits | None = None,
) -> dict[str, Any]:
    """``analyze_bytes`` in a worker; raises AnalysisTimeout or AnalysisFailed."""
    limits = limits or SandboxLimits()
    payload = pickle.dumps((data, evidence, options, limits, MAX_OUTPUT_BYTES))
    command = _command()
    with tempfile.TemporaryFile() as out:
        try:
            proc = subprocess.run(  # noqa: S603  # nosec B603 (fixed command, no shell)
                command,
                input=payload,
                stdout=out,
                stderr=subprocess.DEVNULL,  # tracebacks may quote the email: never shown
                timeout=limits.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired:
            raise AnalysisTimeout(
                f"the analysis took longer than {limits.timeout_seconds} seconds and was "
                "stopped; the file may be crafted to exhaust the parsers"
            ) from None
        size = out.tell()
        out.seek(0)
        raw = out.read(MAX_OUTPUT_BYTES + 1) if size <= MAX_OUTPUT_BYTES else b""

    if size >= MAX_OUTPUT_BYTES:
        raise AnalysisFailed(
            f"the analysis result was larger than {MAX_OUTPUT_BYTES // (1024 * 1024)} MiB "
            "and was discarded; the email looks built to exhaust the analyser"
        )
    if proc.returncode != 0 or not raw:
        raise AnalysisFailed(
            f"the analysis process stopped unexpectedly (exit code {proc.returncode}); "
            f"it may have hit the memory ({limits.memory_mb} MiB) or CPU limit"
        )
    try:
        result = json.loads(raw)
        status, body = result["status"], result["body"]
    except (ValueError, KeyError, TypeError):
        raise AnalysisFailed("the analysis process returned an unreadable result") from None

    if status == "ok" and isinstance(body, dict) and body.keys() >= _REPORT_KEYS:
        return body
    if status == "error" and isinstance(body, dict):
        cls = _error_classes().get(str(body.get("type")), AlbireoError)
        raise cls(str(body.get("message")))
    if status == "memory":
        raise AnalysisFailed(
            f"the analysis needed more than {limits.memory_mb} MiB of memory and was stopped"
        )
    if status == "crash" and isinstance(body, str) and body.isidentifier():
        raise AnalysisFailed(f"the analysis failed with an internal error ({body})")
    raise AnalysisFailed("the analysis process returned an unexpected result")
