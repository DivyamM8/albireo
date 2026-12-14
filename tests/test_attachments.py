import gzip
import io
import tarfile
import zipfile
from dataclasses import replace

import pytest

from albireo.core.attachments import analyze_attachments
from albireo.core.attachments.archive import ArchiveListing, Budget, decompress_gzip, list_zip
from albireo.core.attachments.filetype import double_extension, has_bidi_control, sniff
from albireo.core.attachments.htmlfile import is_smuggling, smuggling_indicators
from albireo.core.attachments.office import OfficeFindings, _relationships, _runs_on_open
from albireo.core.attachments.pdf import analyze_pdf
from albireo.core.attachments.qr import decode_qr
from albireo.core.parse import AttachmentPart, parse_email
from albireo.limits import DEFAULT_LIMITS, Limits
from tests.corpus.generate import FAKE_PE, _pdf, _qr_png, _zip


def _signals(*attachments: tuple[str, bytes], limits: Limits = DEFAULT_LIMITS) -> set[str]:
    parsed = parse_email(b"Subject: x\r\n\r\nx", limits)
    parsed.attachments = [
        AttachmentPart(str(i), "application/octet-stream", name, False, data)
        for i, (name, data) in enumerate(attachments, 1)
    ]
    _, signals, _ = analyze_attachments(parsed, limits)
    return {s.id for s in signals}


@pytest.mark.parametrize(
    ("data", "kind"),
    [
        (FAKE_PE, "pe"),
        (b"%PDF-1.7\n", "pdf"),
        (b"\n\n  %PDF-1.4", "pdf"),
        (b"<!DOCTYPE html><html>", "html"),
        (b"<svg xmlns='x'>", "svg"),
        (b"{\\rtf1 hello", "rtf"),
        (_zip([("a.txt", b"x")]), "zip"),
        (_zip([("[Content_Types].xml", b""), ("word/document.xml", b"")]), "ooxml"),
        (_zip([("META-INF/MANIFEST.MF", b"")]), "jar"),
        (b"\x00" * 0x8001 + b"CD001", "iso"),
        (b"BMx not a bitmap", "text"),
        (b"plain words", "text"),
        (bytes(range(256)) * 4, "unknown"),
    ],
)
def test_sniff(data, kind):
    assert sniff(data) == kind


def test_filename_tricks():
    assert double_extension("invoice.pdf.exe") == ("pdf", "exe")
    assert double_extension("Invoice.PDF      .exe") == ("pdf", "exe")
    assert double_extension("report.final.pdf") is None
    assert double_extension("archive.tar.gz") is None
    assert has_bidi_control("photo\u202egnp.scr") and not has_bidi_control("photo.png")


def test_type_mismatch_and_risky_by_content():
    ids = _signals(("holiday.jpg", FAKE_PE))
    assert {"attachment.type_mismatch", "attachment.executable"} <= ids
    assert _signals(("report.txt", b"hello")) == set()


def test_eicar_is_recognised_but_not_stored_in_source():
    eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    assert "attachment.eicar_test_file" in _signals(("eicar.com", eicar))


def test_archive_bomb_by_ratio_and_declared_size():
    bomb = _zip([("z.bin", b"\x00" * (2 * 1024 * 1024))], compress=True)
    assert "attachment.archive_bomb" in _signals(("z.zip", bomb))
    small = Limits(max_archive_declared_bytes=10)
    assert "attachment.archive_bomb" in _signals(("a.zip", _zip([("a", b"x" * 20)])), limits=small)


def test_many_small_compressed_files_are_a_bomb():
    files = [(f"z{i}.bin", b"\x00" * (900 * 1024)) for i in range(16)]
    assert "attachment.archive_bomb" in _signals(("z.zip", _zip(files, compress=True)))


def test_lying_zip_member_size_is_caught():
    data = bytearray(_zip([("a.txt", b"x" * 100)]))
    pos = data.find(b"PK\x01\x02")
    data[pos + 24 : pos + 28] = (10).to_bytes(4, "little")  # central directory: size 10
    listing = list_zip(bytes(data), DEFAULT_LIMITS, Budget(10**6))
    assert listing.bomb_reasons or listing.errors


def test_budget_limits_total_reads():
    listing = list_zip(_zip([("a", b"x" * 100), ("b", b"y" * 100)]), DEFAULT_LIMITS, Budget(150))
    assert [m.data is not None for m in listing.members] == [True, False]
    assert listing.truncated


def test_gzip_bomb_stops_at_budget():
    data = gzip.compress(b"\x00" * 100_000)
    out = ArchiveListing()
    assert decompress_gzip(data, Budget(1000), out) is None
    assert out.bomb_reasons


def test_tgz_contents_are_inspected():
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        info = tarfile.TarInfo("payload/run.vbs")
        info.size = 4
        tf.addfile(info, io.BytesIO(b"x=1\n"))
    assert "attachment.script" in _signals(("logs.tgz", gzip.compress(buf.getvalue())))


def test_archive_depth_limit():
    nested = _zip([("x.exe", FAKE_PE)])
    for _ in range(4):
        nested = _zip([("n.zip", nested)])
    parsed = parse_email(b"Subject: x\r\n\r\nx", DEFAULT_LIMITS)
    parsed.attachments = [AttachmentPart("1", "application/zip", "n.zip", False, nested)]
    _, signals, _ = analyze_attachments(parsed, Limits(max_archive_depth=2))
    assert "max_archive_depth" in parsed.limits_hit
    assert "attachment.archive_nested_too_deep" in {s.id for s in signals}


def test_member_limit():
    many = _zip([(f"f{i}.txt", b"x") for i in range(20)])
    listing = list_zip(many, Limits(max_archive_members=5), Budget(10**6))
    assert len(listing.members) == 5 and listing.truncated


def test_smuggling_needs_build_and_save():
    assert is_smuggling(smuggling_indicators("var b = new Blob([x]); a.download = 'x.iso';"))
    assert not is_smuggling(smuggling_indicators("var b = new Blob([x]);"))
    assert not is_smuggling(smuggling_indicators('<a href="report.pdf" download="r.pdf">'))


def test_runs_on_open():
    for keyword in ("AutoOpen", "Document_Open", "Workbook_Open", "Auto_Close", "AutoExec"):
        assert _runs_on_open(keyword)
    for keyword in ("Action_Click", "TextBox1_Change", "InkPicture1_Painted"):
        assert not _runs_on_open(keyword)


def test_external_relationships():
    found = OfficeFindings()
    _relationships(
        b'<Relationship Id="1" Type="http://x/relationships/attachedTemplate" '
        b'Target="https://evil.example/t.dotm" TargetMode="External"/>'
        b'<Relationship Id="2" Type="http://x/relationships/hyperlink" '
        b'Target="https://ok.example/" TargetMode="External"/>'
        b'<Relationship Id="3" Type="http://x/relationships/image" Target="media/a.png"/>',
        found,
    )
    assert found.remote_templates == ["https://evil.example/t.dotm"]
    assert found.external_links == ["https://ok.example/"]


def test_pdf_launch_embedded_and_garbage():
    pdf = _pdf(
        [
            "<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 4 0 R >> >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /Annots [5 0 R] >>",
            "<< /Names [] >>",
            "<< /Type /Annot /Subtype /Link /A << /S /Launch /F (cmd.exe) >> >>",
        ]
    )
    found = analyze_pdf(pdf, DEFAULT_LIMITS)
    assert {"embedded_file", "launch"} <= set(found.flags)
    broken = analyze_pdf(b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R", DEFAULT_LIMITS)
    assert "auto_action" in broken.flags  # the raw scan still works on a broken file


def test_qr_decoding_and_limits():
    png = _qr_png("https://evil.example/x")
    assert decode_qr(png, 10_000_000) == (["https://evil.example/x"], None)
    texts, error = decode_qr(png, 100)
    assert texts == [] and "too large" in error
    assert decode_qr(b"not an image", 10_000_000)[1]


def test_qr_scan_count_is_limited():
    png = _qr_png("hello")
    limits = replace(DEFAULT_LIMITS, max_qr_images=1)
    parsed = parse_email(b"Subject: x\r\n\r\nx", limits)
    parsed.attachments = [AttachmentPart(str(i), "image/png", None, True, png) for i in (1, 2)]
    analyze_attachments(parsed, limits)
    assert "max_qr_images" in parsed.limits_hit


def test_corrupt_office_file_does_not_crash():
    bad = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + b"\x00" * 600
    ids = _signals(("broken.doc", bad))
    assert "attachment.office.macros" not in ids


def test_zip_member_reading_errors_are_reported():
    data = bytearray(_zip([("a.txt", b"hello world")]))
    data[data.find(b"hello")] ^= 0xFF  # CRC mismatch
    with zipfile.ZipFile(io.BytesIO(bytes(data))) as zf:
        assert zf.testzip() == "a.txt"
    listing = list_zip(bytes(data), DEFAULT_LIMITS, Budget(10**6))
    assert listing.errors
