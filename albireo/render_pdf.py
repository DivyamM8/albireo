"""PDF report with ReportLab, from the same view as the HTML report.

ReportLab paragraphs understand a small markup language (``<b>``, ``<img src=...>``,
``<a href=...>``...). Every value is XML-escaped before it reaches a paragraph, so text
from the email can never become markup: no image is read from disk, no link is made.

The built-in PDF fonts cover Latin-1 only. Other characters are written as ``\\uXXXX``
escapes, which also makes lookalike letters visible (a Cyrillic "a" shows as ``\\u0430``).
"""

from __future__ import annotations

import io
from typing import Any

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from albireo.present import Section, View, build_view

VERDICT_COLOURS = {
    "clean": colors.HexColor("#1f7a4d"),
    "suspicious": colors.HexColor("#a15c00"),
    "malicious": colors.HexColor("#b3261e"),
}
_LINE = colors.HexColor("#d9dde5")
_MUTED = colors.HexColor("#5d6677")


PDF_CELL_MAX = 2500  # characters after escaping; keeps every table row within a page


def pdf_text(value: str, limit: int | None = None) -> str:
    """Escape for ReportLab markup; non-Latin-1 characters become visible escapes.

    ``limit`` cuts the text *after* escaping: one Cyrillic letter becomes six characters,
    so a cut made earlier would not keep the row short.
    """
    safe = "".join(ch if ord(ch) <= 0xFF else f"\\u{ord(ch):04x}" for ch in value)
    if limit is not None and len(safe) > limit:
        cut = limit - 1
        start = safe.rfind("\\u", max(0, cut - 5), cut)
        if start != -1 and start + 6 > cut:  # the cut would split an escape: cut before it
            cut = start
        safe = safe[:cut] + "\u2026"
    safe = safe.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return safe.replace("\n", "<br/>")


def _styles() -> dict[str, ParagraphStyle]:
    base = getSampleStyleSheet()
    body = ParagraphStyle(
        "body", parent=base["BodyText"], fontSize=8.5, leading=11, alignment=TA_LEFT
    )
    return {
        "title": ParagraphStyle("title", parent=base["Title"], fontSize=15, alignment=TA_LEFT),
        "h2": ParagraphStyle("h2", parent=base["Heading2"], fontSize=11.5, spaceBefore=10),
        "body": body,
        "cell": ParagraphStyle("cell", parent=body, fontSize=7.5, leading=9.5),
        "head": ParagraphStyle(
            "head", parent=body, fontSize=7.5, leading=9.5, fontName="Helvetica-Bold"
        ),
        "muted": ParagraphStyle("muted", parent=body, textColor=_MUTED, fontSize=7.5),
        "verdict": ParagraphStyle(
            "verdict", parent=body, fontSize=13, leading=17, fontName="Helvetica-Bold"
        ),
    }


def _table(
    headers: list[str],
    rows: list[list[str]],
    widths: list[float] | None,
    avail: float,
    st: dict[str, ParagraphStyle],
) -> Table:
    weights = widths or [1.0] * len(headers)
    col_widths = [avail * w / sum(weights) for w in weights]
    data = [[Paragraph(pdf_text(h), st["head"]) for h in headers]]
    data += [[Paragraph(pdf_text(c, PDF_CELL_MAX), st["cell"]) for c in row] for row in rows]
    table = Table(data, colWidths=col_widths, repeatRows=1, splitInRow=1)
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LINEBELOW", (0, 0), (-1, -1), 0.4, _LINE),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f3f7")),
                ("LEFTPADDING", (0, 0), (-1, -1), 3),
                ("RIGHTPADDING", (0, 0), (-1, -1), 3),
            ]
        )
    )
    return table


def _pairs(pairs: list[tuple[str, str]], avail: float, st: dict[str, ParagraphStyle]) -> Table:
    data = [
        [Paragraph(pdf_text(k), st["muted"]), Paragraph(pdf_text(v, PDF_CELL_MAX), st["cell"])]
        for k, v in pairs
    ]
    table = Table(data, colWidths=[avail * 0.18, avail * 0.82], splitInRow=1)
    table.setStyle(
        TableStyle(
            [
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 0),
                ("TOPPADDING", (0, 0), (-1, -1), 1),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 1),
            ]
        )
    )
    return table


def _section(section: Section, avail: float, st: dict[str, ParagraphStyle]) -> list[Any]:
    out: list[Any] = [Paragraph(pdf_text(section.title), st["h2"])]
    if section.pairs:
        out.append(_pairs(section.pairs, avail, st))
    if section.table:
        t = section.table
        out.append(_table(t.headers, t.rows, t.widths, avail, st))
    out += [Paragraph(pdf_text(n), st["muted"]) for n in section.notes]
    return [KeepTogether(out[:2]), *out[2:]]


def _verdict(view: View, avail: float, st: dict[str, ParagraphStyle]) -> list[Any]:
    colour = VERDICT_COLOURS[view.verdict]
    out: list[Any] = [
        Paragraph(
            f'<font color="{colour.hexval().replace("0x", "#")}">{view.verdict.upper()}</font>'
            f"&nbsp;&nbsp;score {view.score}",
            st["verdict"],
        ),
        Paragraph(pdf_text(view.thresholds), st["muted"]),
    ]
    if view.decisive:
        out.append(
            Paragraph(
                "<b>Decisive:</b> "
                + pdf_text(", ".join(view.decisive))
                + " (malicious whatever the score)",
                st["body"],
            )
        )
    if view.why:
        rows = [
            [r.points, r.rule_id, f"{r.title}\n{r.description}\nSignals: {r.signals}", r.severity]
            for r in view.why
        ]
        out += [
            Paragraph("Why", st["h2"]),
            _table(["Points", "Rule", "Finding", "Severity"], rows, [0.9, 1, 6.6, 1.1], avail, st),
        ]
    else:
        out.append(Paragraph("No rule matched.", st["body"]))
    return out


def render_pdf(report: dict[str, Any]) -> bytes:
    view = build_view(report)
    st = _styles()
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf,
        pagesize=A4,
        leftMargin=15 * mm,
        rightMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=15 * mm,
        title=f"Albireo report {report['evidence']['sha256'][:16]}",
        author="Albireo",
        subject="Phishing email analysis",
        creator=f"Albireo {report['version']}",
        invariant=1,  # same input, same bytes
    )
    avail = doc.width
    story: list[Any] = [Paragraph(pdf_text(view.title), st["title"])]
    story += _verdict(view, avail, st)
    story += [Spacer(1, 4 * mm), _pairs(view.summary, avail, st)]
    for section in view.sections:
        story += _section(section, avail, st)
    story.append(Spacer(1, 6 * mm))
    story += [Paragraph(pdf_text(line), st["muted"]) for line in view.footer]

    def page_number(canvas: Any, document: Any) -> None:
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(_MUTED)
        canvas.drawRightString(A4[0] - 15 * mm, 8 * mm, f"Albireo report, page {document.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=page_number, onLaterPages=page_number)
    return buf.getvalue()
