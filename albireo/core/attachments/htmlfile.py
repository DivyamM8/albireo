"""HTML and SVG attachments: HTML smuggling, obfuscated script, active SVG content.

HTML smuggling: the attachment carries a file encoded inside its script and makes the
browser build and save it locally, which slips past gateways that scan attachments.
"""

from __future__ import annotations

import re

# Indicators that the page builds and saves a file in the browser.
_SMUGGLING = {
    "blob_constructor": re.compile(r"new\s+blob\s*\("),
    "object_url": re.compile(r"url\s*\.\s*createobjecturl"),
    "ms_save_blob": re.compile(r"mssaveoropenblob|mssaveblob"),
    "download_attribute": re.compile(r"\.\s*download\s*=|\bdownload\s*=\s*[\"']"),
    "file_data_uri": re.compile(
        r"data:application/(?:octet-stream|zip|x-zip|x-zip-compressed|x-msdownload|"
        r"x-iso9660-image|vnd\.ms-|vnd\.openxmlformats|x-rar|x-7z|java-archive)"
    ),
}
_LONG_BASE64 = re.compile(r"[a-z0-9+/]{2000,}={0,2}", re.I)
_OBFUSCATION = {
    "eval": re.compile(r"\beval\s*\("),
    "atob": re.compile(r"\batob\s*\("),
    "unescape": re.compile(r"\bunescape\s*\("),
    "from_char_code": re.compile(r"fromcharcode"),
    "document_write": re.compile(r"document\s*\.\s*write\s*\("),
}
_SVG_ACTIVE = {
    "script": re.compile(r"<\s*script\b"),
    "event_handler": re.compile(r"\son[a-z]+\s*="),
    "foreign_object": re.compile(r"<\s*foreignobject\b"),
    "javascript_uri": re.compile(r"javascript\s*:"),
}


def smuggling_indicators(text: str) -> list[str]:
    lower = text.lower()
    found = [name for name, pattern in _SMUGGLING.items() if pattern.search(lower)]
    if _LONG_BASE64.search(text):
        found.append("long_base64_blob")
    return found


def obfuscation_indicators(text: str) -> list[str]:
    lower = text.lower()
    return [name for name, pattern in _OBFUSCATION.items() if pattern.search(lower)]


def svg_active_content(text: str) -> list[str]:
    lower = text.lower()
    return [name for name, pattern in _SVG_ACTIVE.items() if pattern.search(lower)]


def is_smuggling(indicators: list[str]) -> bool:
    """Builds a file (blob, data URI or long encoded payload) and saves or opens it."""
    builds = {"blob_constructor", "file_data_uri", "long_base64_blob"} & set(indicators)
    saves = {"object_url", "ms_save_blob", "download_attribute"} & set(indicators)
    return bool(builds and saves)
