"""What a file really is (from its bytes) versus what its name claims."""

from __future__ import annotations

import io
import re
import zipfile

# Byte signatures: (offset, magic, type). The first match wins.
_SIGNATURES: tuple[tuple[int, bytes, str], ...] = (
    (0, b"MZ", "pe"),
    (0, b"\x7fELF", "elf"),
    (0, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole"),
    (0, b"PK\x03\x04", "zip"),
    (0, b"PK\x05\x06", "zip"),  # empty archive
    (0, b"Rar!\x1a\x07", "rar"),
    (0, b"7z\xbc\xaf\x27\x1c", "7z"),
    (0, b"\x1f\x8b", "gzip"),
    (0, b"BZh", "bzip2"),
    (0, b"\xfd7zXZ\x00", "xz"),
    (0, b"MSCF", "cab"),
    (0, b"{\\rt", "rtf"),
    (0, b"L\x00\x00\x00\x01\x14\x02\x00", "lnk"),
    (0, b"\xe4\x52\x5c\x7b\x8c\xd8\xa7\x4d\xae\xb1\x53\x78\xd0\x29\x96\xd3", "onenote"),
    (0, b"vhdxfile", "vhdx"),
    (0, b"conectix", "vhd"),
    (0, b"\x89PNG\r\n\x1a\n", "png"),
    (0, b"\xff\xd8\xff", "jpeg"),
    (0, b"GIF87a", "gif"),
    (0, b"GIF89a", "gif"),
    (0, b"BM", "bmp"),
    (0, b"II*\x00", "tiff"),
    (0, b"MM\x00*", "tiff"),
    (0x8001, b"CD001", "iso"),
    (0x8801, b"CD001", "iso"),
    (0x9001, b"CD001", "iso"),
    (257, b"ustar", "tar"),
)
_HTML_MARKERS = re.compile(rb"<\s*(?:!doctype\s+html|html|head|body|script|iframe|form)\b", re.I)
_SVG_MARKER = re.compile(rb"<\s*svg\b", re.I)

IMAGE_TYPES = frozenset({"png", "jpeg", "gif", "bmp", "tiff", "webp"})
ARCHIVE_TYPES = frozenset({"zip", "gzip", "tar", "rar", "7z", "bzip2", "xz", "cab"})

# What each extension should contain. Extensions not listed are not checked for mismatch.
EXPECTED: dict[str, frozenset[str]] = {}
for _types, _exts in (
    ({"pdf"}, "pdf"),
    ({"ole"}, "doc dot xls xlt ppt pps pot msg msi"),
    ({"ooxml"}, "docx docm dotx dotm xlsx xlsm xlsb xltx xltm pptx pptm ppsx ppsm potx potm"),
    ({"odf"}, "odt ods odp"),
    ({"rtf"}, "rtf"),
    ({"zip", "ooxml", "odf", "jar"}, "zip"),
    ({"jar", "zip"}, "jar"),
    ({"png"}, "png"),
    ({"jpeg"}, "jpg jpeg jpe"),
    ({"gif"}, "gif"),
    ({"bmp"}, "bmp"),
    ({"tiff"}, "tif tiff"),
    ({"webp"}, "webp"),
    ({"svg", "xml"}, "svg"),
    ({"html", "svg", "xml", "text"}, "html htm shtml xhtml"),
    ({"text", "html", "xml"}, "txt csv log ics vcf eml xml"),
    ({"pe"}, "exe dll scr com cpl ocx sys"),
    ({"iso"}, "iso"),
    ({"vhd"}, "vhd"),
    ({"vhdx"}, "vhdx"),
    ({"gzip"}, "gz tgz"),
    ({"tar"}, "tar"),
    ({"rar"}, "rar"),
    ({"7z"}, "7z"),
    ({"cab"}, "cab"),
    ({"lnk"}, "lnk"),
    ({"onenote"}, "one"),
):
    for _ext in _exts.split():
        EXPECTED[_ext] = frozenset(_types)

# Risky categories by extension.
RISKY_EXTENSIONS: dict[str, str] = {}
for _category, _exts in (
    ("executable", "exe scr com pif cpl dll msc ocx sys gadget"),
    ("script", "js jse vbs vbe wsf wsh ws wsc sct ps1 psm1 psd1 bat cmd hta reg inf scf"),
    ("disk_image", "iso img vhd vhdx"),
    ("shortcut", "lnk url website library-ms settingcontent-ms searchconnector-ms"),
    ("installer", "msi msix msixbundle appx appxbundle appinstaller application xll xla xlam"),
    ("java", "jar"),
    ("onenote", "one onepkg"),
    ("help_file", "chm hlp"),
    ("html", "html htm shtml xhtml svg"),
):
    for _ext in _exts.split():
        RISKY_EXTENSIONS[_ext] = _category

# Risky categories by real content, whatever the name says.
RISKY_TYPES = {
    "pe": "executable",
    "elf": "executable",
    "iso": "disk_image",
    "vhd": "disk_image",
    "vhdx": "disk_image",
    "lnk": "shortcut",
    "onenote": "onenote",
    "jar": "java",
    "html": "html",
    "svg": "html",
}

# Extensions people expect to be harmless documents: the decoy in "invoice.pdf.exe".
DECOY_EXTENSIONS = frozenset(
    {
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv",
        "jpg", "jpeg", "png", "gif", "zip", "rar", "htm", "html", "odt",
    }
)  # fmt: skip
_BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")


def sniff(data: bytes) -> str:
    """Best guess of the real file type from the content."""
    for offset, magic, kind in _SIGNATURES:
        if data[offset : offset + len(magic)] == magic:
            if kind == "zip":
                return _zip_kind(data)
            if kind == "bmp" and (len(data) < 26 or data[14] not in (12, 40, 52, 56, 108, 124)):
                continue  # "BM" alone is too weak: check the BMP header size field
            return kind
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    if data[:1024].lstrip().startswith(b"%PDF-") or b"%PDF-" in data[:1024]:
        return "pdf"
    head = data[:4096]
    if _SVG_MARKER.search(head):
        return "svg"
    if _HTML_MARKERS.search(head):
        return "html"
    if head.lstrip().startswith(b"<?xml"):
        return "xml"
    if _looks_like_text(head):
        return "text"
    return "unknown"


def _zip_kind(data: bytes) -> str:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as zf:
            names = set(zf.namelist()[:5000])
    except (zipfile.BadZipFile, ValueError, OSError, EOFError):
        return "zip"
    if "[Content_Types].xml" in names and any(
        n.startswith(("word/", "xl/", "ppt/")) for n in names
    ):
        return "ooxml"
    if "mimetype" in names and any(n == "content.xml" for n in names):
        return "odf"
    if "META-INF/MANIFEST.MF" in names:
        return "jar"
    return "zip"


def _looks_like_text(head: bytes) -> bool:
    if not head:
        return False
    if b"\x00" in head:
        return head[:2] in (b"\xff\xfe", b"\xfe\xff")  # UTF-16 with BOM
    try:
        head.decode("utf-8")
        return True
    except UnicodeDecodeError as exc:
        return exc.start >= len(head) - 4  # cut in the middle of a character


def extension(filename: str | None) -> str | None:
    if not filename or "." not in filename:
        return None
    ext = filename.rsplit(".", 1)[1].strip().lower()
    return ext or None


def double_extension(filename: str | None) -> tuple[str, str] | None:
    """("pdf", "exe") for "invoice.pdf.exe" or "invoice.pdf      .exe"."""
    if not filename:
        return None
    parts = [p.strip().lower() for p in filename.split(".")]
    if len(parts) < 3:
        return None
    decoy, real = parts[-2], parts[-1]
    if decoy in DECOY_EXTENSIONS and real in RISKY_EXTENSIONS and real != decoy:
        return decoy, real
    return None


def has_bidi_control(filename: str | None) -> bool:
    return bool(filename and _BIDI.search(filename))
