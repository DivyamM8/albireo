"""Parse the raw message into headers and a bounded list of MIME parts.

Nothing is rendered or executed here: HTML stays text, attachments stay bytes.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser
from typing import Any

from albireo.limits import Limits
from albireo.text import clean_raw, decode_header_value


@dataclass(frozen=True, slots=True)
class MimePart:
    path: str
    content_type: str
    disposition: str | None
    filename: str | None
    size: int | None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True, slots=True)
class BodyPart:
    """A text/plain or text/html part that is shown as the message body (not an attachment)."""

    path: str
    content_type: str
    text: str
    truncated: bool


@dataclass(frozen=True, slots=True)
class AttachmentPart:
    """Any other leaf part: attachments and inline images. ``data`` is the decoded payload."""

    path: str
    content_type: str
    filename: str | None
    inline: bool
    data: bytes


@dataclass(slots=True)
class ParsedEmail:
    message: EmailMessage
    raw_headers: list[tuple[str, str]]
    parts: list[MimePart] = field(default_factory=list)
    bodies: list[BodyPart] = field(default_factory=list)
    attachments: list[AttachmentPart] = field(default_factory=list)
    defects: list[str] = field(default_factory=list)
    limits_hit: list[str] = field(default_factory=list)

    def raw_values(self, name: str) -> list[str]:
        """All values of a header, top to bottom, unfolded but not decoded."""
        key = name.lower()
        return [clean_raw(v) for n, v in self.raw_headers if n.strip().lower() == key]

    def values(self, name: str) -> list[str]:
        """All values of a header, top to bottom, with encoded words decoded."""
        key = name.lower()
        return [decode_header_value(v) for n, v in self.raw_headers if n.strip().lower() == key]

    def first(self, name: str) -> str | None:
        found = self.values(name)
        return found[0] if found else None


def parse_email(data: bytes, limits: Limits) -> ParsedEmail:
    msg = BytesParser(policy=policy.default).parsebytes(data)
    if not isinstance(msg, EmailMessage):  # policy.default always builds EmailMessage
        raise TypeError("unexpected message class from the parser")
    limits_hit: list[str] = []

    raw = list(msg.raw_items())
    if len(raw) > limits.max_headers:
        raw = raw[: limits.max_headers]
        limits_hit.append("max_headers")
    capped = []
    for name, value in raw:
        text = str(value)
        if len(text) > limits.max_header_value_chars:
            text = text[: limits.max_header_value_chars]
            if "max_header_value_chars" not in limits_hit:
                limits_hit.append("max_header_value_chars")
        capped.append((str(name), text))

    parsed = ParsedEmail(message=msg, raw_headers=capped, limits_hit=limits_hit)
    _walk(msg, "0", 0, parsed, limits)
    parsed.defects = parsed.defects + _collect_defects(msg, limits)
    return parsed


def _safe(parsed: ParsedEmail, path: str, what: str, fn: Any, default: Any) -> Any:
    """Read one property of a MIME part. The standard library's header parser has bugs on
    crafted input (IndexError, RecursionError...); one bad header must not stop the analysis."""
    try:
        return fn()
    except MemoryError:
        raise
    except Exception as exc:
        parsed.defects.append(f"part {path}: {what} could not be parsed ({type(exc).__name__})")
        return default


def _walk(part: Message, path: str, depth: int, parsed: ParsedEmail, limits: Limits) -> None:
    if len(parsed.parts) >= limits.max_mime_parts:
        _hit(parsed, "max_mime_parts")
        return
    if depth > limits.max_mime_depth:
        _hit(parsed, "max_mime_depth")
        return
    filename = _safe(parsed, path, "file name", part.get_filename, None)
    size = None
    content_type = _safe(parsed, path, "content type", part.get_content_type, "text/plain")
    disposition = _safe(parsed, path, "content disposition", part.get_content_disposition, None)
    if not part.is_multipart():
        payload = _safe(parsed, path, "body", lambda: part.get_payload(decode=True), None)
        if isinstance(payload, bytes):
            size = len(payload)
            if content_type in BODY_TYPES and disposition != "attachment" and not filename:
                charset = _safe(parsed, path, "charset", part.get_content_charset, None)
                text = _decode_text(payload, charset)
                truncated = len(text) > limits.max_body_chars
                if truncated:
                    text = text[: limits.max_body_chars]
                    _hit(parsed, "max_body_chars")
                parsed.bodies.append(BodyPart(path, content_type, text, truncated))
            else:
                parsed.attachments.append(
                    AttachmentPart(
                        path=path,
                        content_type=content_type,
                        filename=decode_header_value(filename) if filename else None,
                        inline=disposition != "attachment",
                        data=payload,
                    )
                )
    parsed.parts.append(
        MimePart(
            path=path,
            content_type=content_type,
            disposition=disposition,
            filename=decode_header_value(filename) if filename else None,
            size=size,
        )
    )
    if part.is_multipart():
        children = part.get_payload()
        if isinstance(children, list):
            for i, child in enumerate(children, 1):
                child_path = str(i) if path == "0" else f"{path}.{i}"
                _walk(child, child_path, depth + 1, parsed, limits)


BODY_TYPES = frozenset({"text/plain", "text/html"})


def _decode_text(payload: bytes, charset: str | None) -> str:
    """Decode with the declared charset; unknown or non-text codecs fall back to UTF-8."""
    try:
        return payload.decode(charset or "utf-8", errors="replace")
    except (LookupError, UnicodeError, TypeError, ValueError):  # ValueError: NUL in the name
        return payload.decode("utf-8", errors="replace")


def _hit(parsed: ParsedEmail, name: str) -> None:
    if name not in parsed.limits_hit:
        parsed.limits_hit.append(name)


def _collect_defects(msg: Message, limits: Limits) -> list[str]:
    """Parser defect class names (for example MissingHeaderBodySeparatorDefect), deduplicated."""
    seen: dict[str, None] = {}
    stack: list[tuple[Message, int]] = [(msg, 0)]
    visited = 0
    while stack and visited < limits.max_mime_parts:
        part, depth = stack.pop()
        visited += 1
        for defect in getattr(part, "defects", []):
            seen[type(defect).__name__] = None
        if part.is_multipart() and depth < limits.max_mime_depth:
            children = part.get_payload()
            if isinstance(children, list):
                stack.extend((c, depth + 1) for c in children)
    return list(seen)
