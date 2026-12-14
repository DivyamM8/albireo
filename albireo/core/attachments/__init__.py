"""Attachments and inline images: real type, risky types, Office macros, PDFs, archives,
HTML smuggling and QR codes. Nothing is opened, rendered or run.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any

from albireo.core.attachments import htmlfile
from albireo.core.attachments.archive import (
    ArchiveListing,
    Budget,
    Member,
    decompress_gzip,
    list_tar,
    list_zip,
)
from albireo.core.attachments.filetype import (
    ARCHIVE_TYPES,
    EXPECTED,
    IMAGE_TYPES,
    RISKY_EXTENSIONS,
    RISKY_TYPES,
    double_extension,
    extension,
    has_bidi_control,
    sniff,
)
from albireo.core.attachments.office import analyze_office
from albireo.core.attachments.pdf import analyze_pdf
from albireo.core.attachments.qr import decode_qr
from albireo.core.html import analyze_html
from albireo.core.parse import ParsedEmail
from albireo.core.urls import Link, urls_in_text
from albireo.limits import Limits
from albireo.model import Signal, SignalGroup

# The EICAR anti-virus test string, assembled so this source file does not contain it.
_EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$" + b"H+H*"

CATEGORY_MESSAGES = {
    "executable": "An attachment is a program (executable).",
    "script": "An attachment is a script that Windows runs when opened (.js, .vbs, .ps1, ...).",
    "disk_image": "An attachment is a disk image (.iso, .img, .vhd), often used to slip "
    "programs past security checks.",
    "shortcut": "An attachment is a shortcut file (.lnk, .url), which can run commands.",
    "installer": "An attachment installs software or an add-in (.msi, .appx, .xll, ...).",
    "java": "An attachment is a Java program (.jar).",
    "onenote": "An attachment is a OneNote file, often used to hide scripts behind images.",
    "help_file": "An attachment is a compiled help file (.chm), which can run scripts.",
    "html": "An attachment is a web page or SVG image; these can carry phishing pages or scripts.",
}
ARCHIVE_UNLISTED = frozenset({"rar", "7z", "bzip2", "xz", "cab"})


@dataclass(slots=True)
class _Context:
    limits: Limits
    group: SignalGroup
    budget: Budget
    links: list[Link] = field(default_factory=list)
    qr_scans: int = 0
    limits_hit: set[str] = field(default_factory=set)


def analyze_attachments(
    parsed: ParsedEmail, limits: Limits
) -> tuple[list[dict[str, Any]], list[Signal], list[Link]]:
    ctx = _Context(
        limits, SignalGroup(limits.max_examples_per_signal), Budget(limits.max_archive_read_bytes)
    )
    reports = []
    for part in parsed.attachments:
        label = part.filename or f"part {part.path}"
        report = _inspect(part.filename, part.data, label, part.path, 0, ctx)
        report.update({"part": part.path, "content_type": part.content_type, "inline": part.inline})
        reports.append(report)
    for name in sorted(ctx.limits_hit):
        if name not in parsed.limits_hit:
            parsed.limits_hit.append(name)
    return reports, ctx.group.signals(), ctx.links


def _hashes(data: bytes) -> dict[str, str]:
    return {
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
    }


def _name_checks(name: str | None, kind: str | None, label: str, ctx: _Context) -> list[str]:
    """Checks that need only the file name (and the real type, when known)."""
    ext = extension(name)
    categories = []
    if ext in RISKY_EXTENSIONS:
        categories.append(RISKY_EXTENSIONS[ext])
    if kind in RISKY_TYPES and RISKY_TYPES[kind] not in categories:
        categories.append(RISKY_TYPES[kind])
    for category in categories:
        ctx.group.add(
            f"attachment.{category}",
            CATEGORY_MESSAGES[category],
            {"attachment": label, "detected_type": kind},
        )
    if pair := double_extension(name):
        ctx.group.add(
            "attachment.double_extension",
            "A file name hides its real extension behind a harmless-looking one (invoice.pdf.exe).",
            {"attachment": label, "shown_as": pair[0], "real": pair[1]},
        )
    if has_bidi_control(name):
        ctx.group.add(
            "attachment.bidi_filename",
            "A file name contains invisible direction-control characters that make it "
            "display differently (for example 'invoice\\u202efdp.exe' shows as 'invoiceexe.pdf').",
            {"attachment": label},
        )
    if ext in EXPECTED and kind and kind != "unknown" and kind not in EXPECTED[ext]:
        ctx.group.add(
            "attachment.type_mismatch",
            "A file's content does not match its extension.",
            {"attachment": label, "extension": ext, "detected_type": kind},
        )
    return categories


def _inspect(
    name: str | None, data: bytes, label: str, part: str, depth: int, ctx: _Context
) -> dict[str, Any]:
    kind = sniff(data)
    report: dict[str, Any] = {
        "name": name,
        "label": label,
        "size": len(data),
        "detected_type": kind,
        "extension": extension(name),
        **_hashes(data),
        "categories": _name_checks(name, kind, label, ctx),
        "errors": [],
    }
    if _EICAR in data[:4096]:
        ctx.group.add(
            "attachment.eicar_test_file",
            "An attachment is the EICAR anti-virus test file (harmless, used to test scanners).",
            {"attachment": label},
        )

    if kind in {"ole", "ooxml"}:
        report["office"] = _office(data, name, kind, label, part, ctx)
    elif kind == "pdf":
        report["pdf"] = _pdf(data, label, part, ctx)
    elif kind in IMAGE_TYPES:
        report["qr_codes"] = _qr(data, label, part, ctx)
    elif kind in {"html", "svg"} or report["extension"] in {"html", "htm", "svg", "shtml"}:
        report["html"] = _html(data, kind, label, part, ctx)

    if kind in {"zip", "jar", "tar", "gzip"}:
        report["archive"], report["members"] = _archive(data, kind, name, label, part, depth, ctx)
    elif kind in ARCHIVE_UNLISTED:
        ctx.group.add(
            "attachment.archive_unlisted",
            "An archive format Albireo cannot list yet; its contents were not checked.",
            {"attachment": label, "detected_type": kind},
        )
    return report


def _office(data, name, kind, label, part, ctx) -> dict[str, Any]:
    found = analyze_office(data, name or "attachment", kind)
    ev = {"attachment": label}
    if found.vba:
        ctx.group.add(
            "attachment.office.macros",
            "An Office document contains VBA macros.",
            {**ev, "modules": found.modules[:10]},
        )
    if found.xlm:
        ctx.group.add(
            "attachment.office.xlm_macros",
            "A spreadsheet contains Excel 4.0 (XLM) macros, an old format abused by malware.",
            ev,
        )
    if found.autoexec:
        ctx.group.add(
            "attachment.office.autoexec",
            "Macros run automatically when the document is opened or closed.",
            {**ev, "triggers": found.autoexec[:10]},
        )
    if found.event_handlers:
        ctx.group.add(
            "attachment.office.event_macros",
            "Macros are attached to controls or events in the document (clicks, changes); "
            "some events fire without the reader doing anything.",
            {**ev, "handlers": found.event_handlers[:10]},
        )
    if found.suspicious:
        ctx.group.add(
            "attachment.office.suspicious_macro",
            "Macro code uses commands typical of malware (running programs, downloading "
            "files, hiding code).",
            {**ev, "keywords": found.suspicious[:15]},
        )
    if found.encrypted:
        ctx.group.add(
            "attachment.office.encrypted",
            "An Office document is encrypted, so its contents could not be checked.",
            ev,
        )
    for target in found.remote_templates:
        ctx.group.add(
            "attachment.office.remote_template",
            "An Office document loads a template or object from the internet when opened.",
            {**ev, "target": target},
        )
        ctx.links.append(Link(target, None, "attachment:office-template", part))
    ctx.links.extend(Link(u, None, "attachment:office", part) for u in found.external_links)
    _errors(found.errors, label, ctx)
    return found.to_dict()


_PDF_MESSAGES = {
    "javascript": "A PDF contains JavaScript.",
    "auto_action": "A PDF runs an action automatically when opened or viewed.",
    "launch": "A PDF can launch a program or open a file.",
    "embedded_file": "A PDF carries an embedded file.",
    "form_submit": "A PDF form sends data to a server.",
    "rich_media": "A PDF embeds rich media (Flash or video).",
    "xfa_form": "A PDF uses an XFA form, which can contain scripts.",
    "encrypted": "A PDF is encrypted, which can hide its contents from scanners.",
}


def _pdf(data, label, part, ctx) -> dict[str, Any]:
    found = analyze_pdf(data, ctx.limits)
    for flag in found.flags:
        ctx.group.add(f"attachment.pdf.{flag}", _PDF_MESSAGES[flag], {"attachment": label})
    if found.obfuscated_names:
        ctx.group.add(
            "attachment.pdf.obfuscated_names",
            "A PDF hides keywords with hex escapes (/J#61vaScript), a trick to evade scanners.",
            {"attachment": label},
        )
    ctx.links.extend(Link(u, None, "attachment:pdf", part) for u in found.uris)
    qr_codes = []
    for index, image in enumerate(found.images):
        qr_codes += _qr(image, f"{label} (image {index + 1})", part, ctx)
    _errors(found.errors, label, ctx)
    return {**found.to_dict(), "qr_codes": qr_codes}


def _qr(data, label, part, ctx) -> list[str]:
    if ctx.qr_scans >= ctx.limits.max_qr_images:
        ctx.limits_hit.add("max_qr_images")
        return []
    ctx.qr_scans += 1
    texts, error = decode_qr(data, ctx.limits.max_image_pixels)
    if error:
        _errors([error], label, ctx)
    for text in texts:
        ctx.group.add(
            "attachment.qr_code",
            "An image contains a QR code. Phishing uses QR codes to move victims to a phone, "
            "away from email link protection.",
            {"attachment": label, "text": text},
        )
        urls = urls_in_text(text) or ([text.strip()] if "://" in text else [])
        ctx.links.extend(Link(u, "[QR code]", "attachment:qr", part) for u in urls)
    return texts


def _html(data, kind, label, part, ctx) -> dict[str, Any]:
    text = data[: ctx.limits.max_script_scan_chars].decode("utf-8", errors="replace")
    smuggling = htmlfile.smuggling_indicators(text)
    obfuscation = htmlfile.obfuscation_indicators(text)
    ev = {"attachment": label}
    if htmlfile.is_smuggling(smuggling):
        ctx.group.add(
            "attachment.html_smuggling",
            "An HTML attachment builds a file inside the browser and saves it (HTML "
            "smuggling), a way to deliver malware past attachment scanners.",
            {**ev, "indicators": smuggling},
        )
    decoders = {"atob", "unescape", "from_char_code"} & set(obfuscation)
    runners = {"eval", "document_write"} & set(obfuscation)
    if decoders and (runners or "long_base64_blob" in smuggling):
        ctx.group.add(
            "attachment.html_obfuscated_script",
            "An HTML attachment decodes hidden script at run time.",
            {**ev, "indicators": sorted(decoders | runners)},
        )
    svg_active: list[str] = []
    if kind == "svg":
        svg_active = htmlfile.svg_active_content(text)
        if svg_active:
            ctx.group.add(
                "attachment.svg_active",
                "An SVG image contains script or event handlers; opened in a browser it "
                "behaves like a web page.",
                {**ev, "indicators": svg_active},
            )
    page = analyze_html(text, ctx.limits)
    if any(f["has_password"] for f in page.forms):
        ctx.group.add(
            "attachment.html_credential_form",
            "An HTML attachment is a page asking for a password: a local phishing page.",
            {**ev, "actions": [f["action"] for f in page.forms][:5]},
        )
    ctx.links.extend(Link(r.url, r.text, "attachment:html", part) for r in page.links)
    return {
        "smuggling_indicators": smuggling,
        "obfuscation_indicators": obfuscation,
        "svg_active_content": svg_active,
        "forms": page.forms,
    }


def _archive(data, kind, name, label, part, depth, ctx):
    limits = ctx.limits
    if kind == "gzip":
        listing = ArchiveListing()
        inner = decompress_gzip(data, ctx.budget, listing)
        if inner is not None:
            inner_name = name[:-3] if name and name.lower().endswith(".gz") else None
            if name and name.lower().endswith(".tgz"):
                inner_name = name[:-4] + ".tar"
            listing.members.append(Member(inner_name or "(gzip content)", len(inner), data=inner))
    elif kind == "tar":
        listing = list_tar(data, limits, ctx.budget)
    else:
        listing = list_zip(data, limits, ctx.budget)

    ev = {"attachment": label}
    if listing.encrypted:
        ctx.group.add(
            "attachment.archive_encrypted",
            "An archive is password-protected, so its contents could not be checked; "
            "attackers send the password in the email.",
            ev,
        )
    if listing.bomb_reasons:
        ctx.group.add(
            "attachment.archive_bomb",
            "An archive looks like a decompression bomb; it was not expanded.",
            {**ev, "reasons": listing.bomb_reasons[:5]},
        )
    if listing.truncated:
        ctx.limits_hit.add("archive_contents")
    _errors(listing.errors, label, ctx)

    members = []
    for member in listing.members:
        member_label = f"{label}/{member.name}"
        if member.data is not None and depth + 1 <= limits.max_archive_depth:
            sub = _inspect(member.name, member.data, member_label, part, depth + 1, ctx)
            members.append({**member.to_dict(), **sub})
        else:
            if member.data is not None:
                ctx.limits_hit.add("max_archive_depth")
                if sniff(member.data) in ARCHIVE_TYPES:
                    ctx.group.add(
                        "attachment.archive_nested_too_deep",
                        "Archives are nested deeper than Albireo unpacks; deep nesting is a "
                        "way to hide files or build a decompression bomb.",
                        {"attachment": member_label, "max_depth": limits.max_archive_depth},
                    )
            categories = _name_checks(member.name, None, member_label, ctx)
            members.append({**member.to_dict(), "label": member_label, "categories": categories})
        member.data = None  # free memory early
    summary = {
        "type": kind,
        "member_count": len(listing.members),
        "encrypted": listing.encrypted,
        "truncated": listing.truncated,
        "bomb_reasons": listing.bomb_reasons,
    }
    return summary, members


def _errors(errors: list[str], label: str, ctx: _Context) -> None:
    for error in errors:
        ctx.group.add(
            "attachment.parse_error",
            "Part of an attachment could not be analysed (it may be damaged or deliberately "
            "malformed).",
            {"attachment": label, "error": error},
        )
