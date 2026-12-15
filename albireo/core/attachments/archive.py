"""Archives (ZIP, gzip, tar): list the contents without extracting to disk.

Zip-bomb protection: declared sizes are checked before anything is read, every read
is capped, and all archives in one email share a budget of decompressed bytes.
"""

from __future__ import annotations

import gzip
import io
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Any

from albireo.limits import Limits

# Many small, highly compressed files add up: check the ratio of the whole archive too.
AGGREGATE_RATIO_MIN_BYTES = 10 * 1024 * 1024


@dataclass(slots=True)
class Budget:
    """Decompressed bytes still allowed for this email."""

    remaining: int

    def take(self, wanted: int) -> int:
        allowed = max(0, min(wanted, self.remaining))
        self.remaining -= allowed
        return allowed


@dataclass(slots=True)
class Member:
    name: str
    size: int | None
    compressed_size: int | None = None
    encrypted: bool = False
    data: bytes | None = None  # read only when within limits; not kept in the report

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "size": self.size,
            "compressed_size": self.compressed_size,
            "encrypted": self.encrypted,
        }


@dataclass(slots=True)
class ArchiveListing:
    members: list[Member] = field(default_factory=list)
    truncated: bool = False
    bomb_reasons: list[str] = field(default_factory=list)
    encrypted: bool = False
    errors: list[str] = field(default_factory=list)


def list_zip(data: bytes, limits: Limits, budget: Budget) -> ArchiveListing:
    out = ArchiveListing()
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError, EOFError) as exc:
        out.errors.append(f"cannot read ZIP: {type(exc).__name__}")
        return out
    with zf:
        infos = [i for i in zf.infolist() if not i.is_dir()]
        if len(infos) > limits.max_archive_members:
            infos = infos[: limits.max_archive_members]
            out.truncated = True
        declared = sum(i.file_size for i in infos)
        if declared > limits.max_archive_declared_bytes:
            out.bomb_reasons.append(f"declared uncompressed size {declared} bytes")
        compressed = sum(i.compress_size for i in infos)
        overall = declared / max(compressed, 1)
        if overall > limits.max_compression_ratio and declared > AGGREGATE_RATIO_MIN_BYTES:
            out.bomb_reasons.append(f"whole archive compresses {overall:.0f}:1")
        for info in infos:
            member = Member(info.filename, info.file_size, info.compress_size)
            member.encrypted = bool(info.flag_bits & 0x1)
            out.encrypted |= member.encrypted
            ratio = info.file_size / max(info.compress_size, 1)
            if ratio > limits.max_compression_ratio and info.file_size > 1024 * 1024:
                out.bomb_reasons.append(f"{info.filename}: compression ratio {ratio:.0f}:1")
            elif not member.encrypted and not out.bomb_reasons:
                member.data = _read_zip_member(zf, info, budget, out)
            out.members.append(member)
    return out


def _read_zip_member(
    zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: Budget, out: ArchiveListing
) -> bytes | None:
    allowed = budget.take(info.file_size)
    if allowed < info.file_size:
        out.truncated = True
        return None
    try:
        with zf.open(info) as fh:
            data = fh.read(allowed + 1)
    except (  # ValueError: a corrupt header offset ("negative seek value")
        zipfile.BadZipFile,
        NotImplementedError,
        RuntimeError,
        OSError,
        EOFError,
        ValueError,
        zlib.error,
    ):
        out.errors.append(f"cannot read member {info.filename}")
        return None
    if len(data) > allowed:  # the declared size was a lie
        out.bomb_reasons.append(f"{info.filename}: larger than its declared size")
        return None
    return data


def decompress_gzip(data: bytes, budget: Budget, out: ArchiveListing) -> bytes | None:
    allowed = budget.take(budget.remaining)
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data)) as fh:
            inner = fh.read(allowed + 1)
    except (OSError, EOFError, ValueError, zlib.error) as exc:
        out.errors.append(f"cannot decompress gzip: {type(exc).__name__}")
        budget.remaining += allowed
        return None
    budget.remaining += allowed - min(len(inner), allowed)
    if len(inner) > allowed:
        out.bomb_reasons.append("gzip expands beyond the decompression budget")
        return None
    return inner


def list_tar(data: bytes, limits: Limits, budget: Budget) -> ArchiveListing:
    out = ArchiveListing()
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tf:
            for count, info in enumerate(tf):
                if count >= limits.max_archive_members:
                    out.truncated = True
                    break
                if not info.isfile():
                    continue
                member = Member(info.name, info.size)
                allowed = budget.take(info.size)
                if allowed == info.size and (fh := tf.extractfile(info)) is not None:
                    member.data = fh.read(allowed)
                else:
                    out.truncated = True
                out.members.append(member)
    except (tarfile.TarError, OSError, EOFError, ValueError, zlib.error) as exc:
        out.errors.append(f"cannot read tar: {type(exc).__name__}")
    return out
