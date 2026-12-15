"""Worker process for :mod:`albireo.sandbox`. Not a public entry point.

Reads ``(data, evidence, options, limits, max_output)`` as pickle from stdin (written by
the parent, so trusted), caps its own resources, analyses, and writes one JSON object to
stdout: ``{"status": "ok" | "error" | "memory" | "crash", "body": ...}``.
"""

from __future__ import annotations

import json
import pickle  # nosec B403 (input comes only from the parent process)
import sys
from typing import Any

from albireo.analysis import analyze_bytes
from albireo.errors import AlbireoError
from albireo.limits import MIB

try:
    import resource
except ImportError:  # pragma: no cover - not Unix
    resource = None  # type: ignore[assignment]


def _cap(memory_mb: int, cpu_seconds: int, max_output: int) -> None:
    if resource is None:  # pragma: no cover - not Unix
        return
    memory = memory_mb * MIB
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_seconds, cpu_seconds + 1))
    resource.setrlimit(resource.RLIMIT_FSIZE, (max_output, max_output))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def _run(data: bytes, evidence: Any, options: Any) -> dict[str, Any]:
    try:
        return {"status": "ok", "body": analyze_bytes(data, evidence, options)}
    except AlbireoError as exc:
        return {"status": "error", "body": {"type": type(exc).__name__, "message": str(exc)}}
    except MemoryError:
        return {"status": "memory", "body": None}
    except Exception as exc:  # only the kind: a message could quote the email
        return {"status": "crash", "body": type(exc).__name__}


def main() -> int:
    raw = sys.stdin.buffer.read()
    # The parent process wrote this pickle; nothing from the email is ever unpickled.
    data, evidence, options, limits, max_output = pickle.loads(raw)  # noqa: S301  # nosec B301
    _cap(limits.memory_mb, limits.timeout_seconds + 1, max_output)
    result = _run(data, evidence, options)
    try:
        text = json.dumps(result, ensure_ascii=True)
    except MemoryError:
        text = json.dumps({"status": "memory", "body": None})
    sys.stdout.write(text)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
