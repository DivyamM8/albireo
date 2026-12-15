"""Office documents: VBA macros, Excel 4 (XLM) macros, encryption, remote templates.

oletools only reads the files: macro code is extracted as text and never run.
"""

from __future__ import annotations

import io
import logging
import re
import warnings
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Any

with warnings.catch_warnings():  # oletools triggers pyparsing deprecation warnings on import
    warnings.simplefilter("ignore")
    import msoffcrypto
    from oletools.olevba import VBA_Parser

for _name in ("olevba", "olefile", "oleobj", "msoffcrypto"):
    logging.getLogger(_name).setLevel(logging.CRITICAL)

_RELATIONSHIP = re.compile(rb"<Relationship\b[^>]*>", re.I)
_ATTR = re.compile(rb'(\w+)\s*=\s*"([^"]*)"')
# External relationship types that make Office fetch and load remote content on open.
_REMOTE_LOAD_TYPES = ("attachedtemplate", "oleobject", "frame", "subdocument")
MAX_RELS_FILES = 200
MAX_RELS_BYTES = 1024 * 1024
MAX_MACRO_LINES_SHOWN = 30


@dataclass(slots=True)
class OfficeFindings:
    vba: bool = False
    xlm: bool = False
    encrypted: bool = False
    modules: list[str] = field(default_factory=list)
    autoexec: list[str] = field(default_factory=list)  # run on open/close
    event_handlers: list[str] = field(default_factory=list)  # run on clicks and other events
    suspicious: list[str] = field(default_factory=list)
    iocs: list[str] = field(default_factory=list)
    remote_templates: list[str] = field(default_factory=list)
    external_links: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "vba_macros": self.vba,
            "xlm_macros": self.xlm,
            "encrypted": self.encrypted,
            "modules": self.modules,
            "autoexec": self.autoexec,
            "event_handlers": self.event_handlers,
            "suspicious_keywords": self.suspicious,
            "iocs": self.iocs,
            "remote_templates": self.remote_templates,
            "errors": self.errors,
        }


def analyze_office(data: bytes, filename: str, kind: str) -> OfficeFindings:
    found = OfficeFindings()
    found.encrypted = _is_encrypted(data)
    if kind == "ooxml":
        _ooxml_parts(data, found)

    try:
        parser = VBA_Parser(filename or "attachment", data=data)
    except MemoryError:
        raise
    except Exception as exc:  # oletools raises many types on malformed input
        found.errors.append(f"oletools could not open the file: {type(exc).__name__}")
        return found
    try:
        found.vba = bool(parser.detect_vba_macros())
        found.xlm = found.xlm or bool(parser.detect_xlm_macros())
        if found.vba or found.xlm:
            for _, stream, _vba_name, _code in parser.extract_all_macros():
                if stream and stream not in found.modules and len(found.modules) < 50:
                    found.modules.append(stream)
            for kind_, keyword, _description in parser.analyze_macros(deobfuscate=False):
                if kind_ == "AutoExec" and not _runs_on_open(str(keyword)):
                    kind_ = "Event"
                bucket = {
                    "AutoExec": found.autoexec,
                    "Event": found.event_handlers,
                    "Suspicious": found.suspicious,
                    "IOC": found.iocs,
                }.get(kind_)
                if bucket is not None and keyword not in bucket and len(bucket) < 50:
                    bucket.append(str(keyword))
    except MemoryError:
        raise
    except Exception as exc:  # malformed VBA projects make oletools raise freely
        found.errors.append(f"macro analysis failed: {type(exc).__name__}")
    finally:
        parser.close()
    return found


_OPEN_CLOSE = re.compile(
    r"^(?:auto_?(?:open|close|exec|new|exit)|(?:document|workbook|presentation)_?"
    r"(?:open|close|new|beforeclose|activate)|documentopen|documentbeforeclose)$",
    re.IGNORECASE,
)


def _runs_on_open(keyword: str) -> bool:
    """Macros run when the document opens or closes (not on a click or other event)."""
    return bool(_OPEN_CLOSE.match(keyword.strip()))


def _is_encrypted(data: bytes) -> bool:
    try:
        return bool(msoffcrypto.OfficeFile(io.BytesIO(data)).is_encrypted())
    except MemoryError:
        raise
    except Exception:  # not an Office file it knows, or malformed
        return False


def _ooxml_parts(data: bytes, found: OfficeFindings) -> None:
    """Excel 4 macro sheets and external relationships, read from the ZIP without extracting."""
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            infos = zf.infolist()
            if any(i.filename.lower().startswith("xl/macrosheets/") for i in infos):
                found.xlm = True
            rels = [i for i in infos if i.filename.lower().endswith(".rels")][:MAX_RELS_FILES]
            for info in rels:
                if info.file_size > MAX_RELS_BYTES:
                    continue
                with zf.open(info) as fh:
                    _relationships(fh.read(MAX_RELS_BYTES), found)
    except (zipfile.BadZipFile, ValueError, OSError, EOFError, RuntimeError, zlib.error):
        found.errors.append("could not read the document's ZIP structure")


def _relationships(xml: bytes, found: OfficeFindings) -> None:
    for tag in _RELATIONSHIP.findall(xml):
        attrs = {k.decode().lower(): v.decode("utf-8", "replace") for k, v in _ATTR.findall(tag)}
        if attrs.get("targetmode", "").lower() != "external":
            continue
        target = attrs.get("target", "")
        rel_type = attrs.get("type", "").lower()
        if rel_type.endswith(_REMOTE_LOAD_TYPES):
            if target not in found.remote_templates:
                found.remote_templates.append(target)
        elif target and target not in found.external_links and len(found.external_links) < 100:
            found.external_links.append(target)
