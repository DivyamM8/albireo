"""PDF checks: JavaScript, automatic actions, launch actions, embedded files, form
submission, and the links and images inside. Nothing in the PDF is rendered or run.
"""

from __future__ import annotations

import io
import logging
import re
from dataclasses import dataclass, field
from typing import Any

from pypdf import PdfReader
from pypdf.generic import DictionaryObject, IndirectObject

from albireo.limits import Limits

logging.getLogger("pypdf").setLevel(logging.CRITICAL)

_NAME = re.compile(rb"/(?:[A-Za-z0-9_.+-]|#[0-9A-Fa-f]{2})+")
_HEX_ESCAPE = re.compile(rb"#([0-9A-Fa-f]{2})")
# Keyword → finding (pdfid-style raw scan; names may be hex-escaped, /J#61vaScript).
_KEYWORDS = {
    b"/JavaScript": "javascript",
    b"/JS": "javascript",
    b"/OpenAction": "auto_action",
    b"/AA": "auto_action",
    b"/Launch": "launch",
    b"/EmbeddedFile": "embedded_file",
    b"/EmbeddedFiles": "embedded_file",
    b"/SubmitForm": "form_submit",
    b"/ImportData": "form_submit",
    b"/RichMedia": "rich_media",
    b"/XFA": "xfa_form",
    b"/Encrypt": "encrypted",
}


@dataclass(slots=True)
class PdfFindings:
    flags: list[str] = field(default_factory=list)
    obfuscated_names: bool = False
    uris: list[str] = field(default_factory=list)
    pages: int | None = None
    images: list[bytes] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "flags": self.flags,
            "obfuscated_names": self.obfuscated_names,
            "uris": self.uris[:50],
            "pages": self.pages,
            "errors": self.errors,
        }

    def flag(self, name: str) -> None:
        if name not in self.flags:
            self.flags.append(name)


def analyze_pdf(data: bytes, limits: Limits) -> PdfFindings:
    found = PdfFindings()
    _raw_scan(data, found)
    try:
        reader = PdfReader(io.BytesIO(data), strict=False)
        if reader.is_encrypted:
            found.flag("encrypted")
            if not reader.decrypt(""):  # many "encrypted" PDFs open without a password
                return found
        found.pages = len(reader.pages)
        _structure(reader, found, limits)
    except MemoryError:
        raise
    except Exception as exc:  # pypdf raises many types on malformed files
        found.errors.append(f"pypdf could not fully read the file: {type(exc).__name__}")
    return found


def _raw_scan(data: bytes, found: PdfFindings) -> None:
    for match in _NAME.finditer(data):
        raw = match.group(0)
        name = _HEX_ESCAPE.sub(lambda m: bytes([int(m.group(1), 16)]), raw)
        if name != raw and name in _KEYWORDS:
            found.obfuscated_names = True
        if finding := _KEYWORDS.get(name):
            found.flag(finding)


def _resolve(obj: Any) -> Any:
    return obj.get_object() if isinstance(obj, IndirectObject) else obj


def _action(action: Any, found: PdfFindings) -> None:
    action = _resolve(action)
    if not isinstance(action, DictionaryObject):
        return
    kind = str(action.get("/S", ""))
    if kind == "/JavaScript":
        found.flag("javascript")
    elif kind == "/Launch":
        found.flag("launch")
    elif kind in {"/SubmitForm", "/ImportData"}:
        found.flag("form_submit")
    elif kind == "/URI":
        uri = _resolve(action.get("/URI"))
        if uri is not None and len(found.uris) < 200:
            text = str(uri)
            if text not in found.uris:
                found.uris.append(text)


def _structure(reader: PdfReader, found: PdfFindings, limits: Limits) -> None:
    root = _resolve(reader.trailer.get("/Root"))
    if isinstance(root, DictionaryObject):
        if "/OpenAction" in root:
            found.flag("auto_action")
            _action(root["/OpenAction"], found)
        if "/AA" in root:
            found.flag("auto_action")
        names = _resolve(root.get("/Names"))
        if isinstance(names, DictionaryObject):
            if "/JavaScript" in names:
                found.flag("javascript")
            if "/EmbeddedFiles" in names:
                found.flag("embedded_file")
        acroform = _resolve(root.get("/AcroForm"))
        if isinstance(acroform, DictionaryObject) and "/XFA" in acroform:
            found.flag("xfa_form")

    for index, page in enumerate(reader.pages):
        if index >= limits.max_pdf_pages:
            break
        if "/AA" in page:
            found.flag("auto_action")
        annots = _resolve(page.get("/Annots"))
        for annot in list(annots or [])[:200]:
            annot = _resolve(annot)
            if isinstance(annot, DictionaryObject):
                if "/A" in annot:
                    _action(annot["/A"], found)
                if "/AA" in annot:
                    found.flag("auto_action")
        if len(found.images) < limits.max_pdf_images:
            try:
                for image in page.images:
                    if len(found.images) >= limits.max_pdf_images:
                        break
                    found.images.append(image.data)
            except MemoryError:
                raise
            except Exception:  # unsupported or broken image streams are skipped
                found.errors.append(f"could not read images on page {index + 1}")
