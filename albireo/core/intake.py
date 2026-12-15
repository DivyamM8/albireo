"""Intake: read the file within limits, hash it, keep a read-only evidence copy."""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from albireo.errors import EvidenceError, InputError, InputTooLarge


@dataclass(frozen=True, slots=True)
class Evidence:
    sha256: str
    size: int
    source_name: str
    received_at: str
    stored_path: str | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def default_data_dir() -> Path:
    """``$ALBIREO_DATA_DIR``, else ``$XDG_DATA_HOME/albireo``, else ``~/.local/share/albireo``."""
    if env := os.environ.get("ALBIREO_DATA_DIR"):
        return Path(env)
    base = os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share"
    return Path(base) / "albireo"


def read_input(path: Path, max_bytes: int) -> bytes:
    """Read a regular file of at most ``max_bytes``; refuse devices, pipes and folders."""
    try:
        if not stat.S_ISREG(os.stat(path).st_mode):
            raise InputError(f"not a regular file: {path}")
        with open(path, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise InputError(f"not a regular file: {path}")
            if st.st_size > max_bytes:
                raise InputTooLarge(f"file is {st.st_size} bytes; the limit is {max_bytes}")
            data = fh.read(max_bytes + 1)
    except FileNotFoundError:
        raise InputError(f"file not found: {path}") from None
    except PermissionError:
        raise InputError(f"permission denied: {path}") from None
    except IsADirectoryError:
        raise InputError(f"not a regular file: {path}") from None
    if len(data) > max_bytes:
        raise InputTooLarge(f"file is larger than the limit of {max_bytes} bytes")
    return data


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def store_evidence(data: bytes, digest: str, directory: Path) -> Path:
    """Write ``<sha256>.eml`` read-only (0444), atomically. Re-storing is a no-op."""
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = directory / f"{digest}.eml"
    if dest.exists():
        if sha256_hex(dest.read_bytes()) != digest:
            raise EvidenceError(f"stored copy {dest} no longer matches its SHA-256")
        return dest
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".incoming-")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp, 0o444)
        os.replace(tmp, dest)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
    return dest


def take_in_bytes(
    data: bytes,
    *,
    source_name: str,
    evidence_dir: Path | None,
    now: datetime | None = None,
) -> Evidence:
    """Hash bytes that are already in memory (a web upload); store a copy unless disabled."""
    digest = sha256_hex(data)
    stored = store_evidence(data, digest, evidence_dir) if evidence_dir is not None else None
    return Evidence(
        sha256=digest,
        size=len(data),
        source_name=source_name,
        received_at=(now or datetime.now(UTC)).isoformat(timespec="seconds"),
        stored_path=str(stored) if stored else None,
    )


def take_in(
    path: Path,
    *,
    max_bytes: int,
    evidence_dir: Path | None,
    now: datetime | None = None,
) -> tuple[bytes, Evidence]:
    """Read and hash ``path``; store a copy in ``evidence_dir`` unless it is None."""
    data = read_input(path, max_bytes)
    evidence = take_in_bytes(data, source_name=path.name, evidence_dir=evidence_dir, now=now)
    return data, evidence
