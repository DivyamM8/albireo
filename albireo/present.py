"""The report as display-ready sections, shared by the HTML and PDF reports.

Every value taken from the email goes through :func:`albireo.text.show` here: control
and invisible characters become visible escapes, and links, addresses and IPs are
defanged. The renderers only add their own escaping (HTML or ReportLab markup).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from albireo.text import defang_ip, safe_display, show

LINKS_SHOWN = 100
MEMBERS_SHOWN = 50
CELL_MAX = 1500  # characters in one table cell; keeps every row printable on one page


@dataclass(slots=True)
class Table:
    headers: list[str]
    rows: list[list[str]]
    widths: list[float] | None = None  # relative column widths, for the PDF


@dataclass(slots=True)
class Section:
    title: str
    pairs: list[tuple[str, str]] = field(default_factory=list)
    table: Table | None = None
    notes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class WhyRow:
    points: str
    rule_id: str
    title: str
    severity: str
    description: str
    signals: str


@dataclass(slots=True)
class View:
    title: str
    verdict: str  # clean | suspicious | malicious
    score: int
    thresholds: str
    decisive: list[str]
    why: list[WhyRow]
    summary: list[tuple[str, str]]
    sections: list[Section]
    footer: list[str]


def _cut(text: str, limit: int = CELL_MAX) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _addr(a: dict[str, Any]) -> str:
    name = f'"{show(a["display_name"])}" ' if a.get("display_name") else ""
    return f"{name}<{show(a['address'])}>"


def _duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    sign = "-" if seconds < 0 else "+"
    h, rem = divmod(abs(int(seconds)), 3600)
    m, s = divmod(rem, 60)
    return f"{sign}{h}h{m:02d}m{s:02d}s" if h else f"{sign}{m}m{s:02d}s" if m else f"{sign}{s}s"


ADDRESSES_SHOWN = 20


def _addresses(msg: dict[str, Any], field_name: str) -> str:
    addrs = msg.get(field_name) or []
    total = (msg.get("address_counts") or {}).get(field_name, len(addrs))
    text = ", ".join(_addr(a) for a in addrs[:ADDRESSES_SHOWN])
    if total > ADDRESSES_SHOWN:
        text += f" ... and {total - ADDRESSES_SHOWN} more"
    return _cut(text)


def _message(msg: dict[str, Any]) -> Section:
    pairs = [
        ("Subject", show(msg["subject"] or "(none)")),
        ("From", _addresses(msg, "from") or "(none)"),
    ]
    if msg.get("reply_to"):
        pairs.append(("Reply-To", _addresses(msg, "reply_to")))
    if msg.get("return_path"):
        pairs.append(("Return-Path", _addr(msg["return_path"])))
    if msg.get("to"):
        pairs.append(("To", _addresses(msg, "to")))
    pairs += [
        ("Date", show(msg["date"] or "(none)")),
        ("Message-ID", show(msg["message_id"] or "(none)")),
    ]
    return Section("Message", pairs)


def _auth(auth: dict[str, Any]) -> Section:
    spf = auth["spf"]
    pairs = [
        (
            "SPF",
            f"{spf['result']}" + (f" (domain {show(spf['domain'])})" if spf["domain"] else "")
            if spf
            else "not recorded",
        )
    ]
    for d in auth["dkim"] or [None]:
        if d is None:
            pairs.append(("DKIM", "not recorded"))
            continue
        bits = [d["result"]]
        if d["domain"]:
            bits.append(f"d={show(d['domain'])}")
        if d["aligned"] is not None:
            bits.append("aligned" if d["aligned"] else "NOT aligned")
        pairs.append(("DKIM", " ".join(bits)))
    if auth.get("dkim_count", 0) > len(auth["dkim"]):
        pairs.append(("", f"... {auth['dkim_count'] - len(auth['dkim'])} more DKIM results"))
    dmarc = auth["dmarc"]
    pairs.append(("DMARC", dmarc["result"] if dmarc else "not recorded"))
    ids = ", ".join(show(i) for i in auth["trusted_authserv_ids"]) or "none"
    notes = [f"Trusted Authentication-Results: {ids} (basis: {auth['basis']})."]
    if auth.get("headers_count", 0) > len(auth["headers"]):
        notes.append(
            f"The email has {auth['headers_count']} Authentication-Results headers; "
            f"the first {len(auth['headers'])} are in the JSON report."
        )
    return Section("Authentication", pairs, notes=notes)


def _route(route: dict[str, Any]) -> Section:
    rows = []
    for hop in route["hops"]:
        ips = ", ".join(
            defang_ip(i["ip"]) + (" (internal)" if i["internal"] else "") for i in hop["from_ips"]
        )
        rows.append(
            [
                str(hop["index"]),
                hop["timestamp"] or "(no time)",
                _cut(show(hop["from_host"] or "?") + (f" [{ips}]" if ips else "")),
                show(hop["by_host"] or "?"),
                _duration(hop["delay_seconds"]),
            ]
        )
    notes = [] if rows else ["No Received headers."]
    if route["origin_ip"]:
        notes.append(
            f"Earliest external IP: {defang_ip(route['origin_ip'])}. Hops below your own "
            "servers can be forged by the sender."
        )
    return Section(
        "Server path (oldest first)",
        table=Table(["#", "Time", "From", "By", "Delay"], rows, [0.4, 2.2, 3.4, 2.6, 1.1])
        if rows
        else None,
        notes=notes,
    )


def _attachment_details(att: dict[str, Any]) -> str:
    bits: list[str] = []
    if att.get("categories"):
        bits.append("risky: " + ", ".join(att["categories"]))
    office = att.get("office") or {}
    flags = [
        k.replace("_", " ") for k in ("vba_macros", "xlm_macros", "encrypted") if office.get(k)
    ]
    if office.get("autoexec"):
        flags.append("runs on open: " + ", ".join(show(a) for a in office["autoexec"]))
    if office.get("event_handlers"):
        flags.append("event macros: " + ", ".join(show(a) for a in office["event_handlers"]))
    if flags:
        bits.append("office: " + "; ".join(flags))
    pdf = att.get("pdf") or {}
    if pdf.get("flags"):
        bits.append("pdf: " + ", ".join(pdf["flags"]))
    for text in att.get("qr_codes") or pdf.get("qr_codes") or []:
        bits.append("QR code: " + show(text))
    archive = att.get("archive")
    if archive:
        extra = ", password-protected" if archive.get("encrypted") else ""
        bits.append(f"archive: {archive['member_count']} file(s){extra}")
    if att.get("sha256"):
        bits.append(f"sha256 {att['sha256']}")
    return _cut("\n".join(bits))


def _attachment_rows(atts: list[dict[str, Any]], depth: int, rows: list[list[str]]) -> None:
    for att in atts[:MEMBERS_SHOWN]:
        name = show(att.get("name") or att.get("label") or "?")
        if att.get("inline"):
            name += " (inline)"
        size = f"{att['size']:,}" if att.get("size") is not None else "?"
        prefix = "    " * depth + ("> " if depth else "")
        rows.append(
            [prefix + name, size, att.get("detected_type") or "not read", _attachment_details(att)]
        )
        _attachment_rows(att.get("members") or [], depth + 1, rows)
    if len(atts) > MEMBERS_SHOWN:
        rows.append(["    " * depth + f"... {len(atts) - MEMBERS_SHOWN} more", "", "", ""])


def _attachments(atts: list[dict[str, Any]]) -> Section:
    rows: list[list[str]] = []
    _attachment_rows(atts, 0, rows)
    return Section(
        f"Attachments ({len(atts)})",
        table=Table(["Name", "Bytes", "Real type", "Details"], rows, [3, 1, 1.2, 4.6])
        if rows
        else None,
        notes=[] if rows else ["No attachments."],
    )


def _links(links: list[dict[str, Any]]) -> Section:
    rows = []
    for link in links[:LINKS_SHOWN]:
        flags = [f for f in link["flags"] if f != "wrapped"]
        if link["wrapped_by"]:
            flags.append("unwrapped from " + ", ".join(link["wrapped_by"]))
        rows.append(
            [
                link["source"],
                _cut(show(link["text"] or ""), 300),
                _cut(show(link["final_url"]), 600),
                ", ".join(flags),
            ]
        )
    notes = [] if rows else ["No links."]
    if len(links) > LINKS_SHOWN:
        notes.append(f"{len(links) - LINKS_SHOWN} more links are in the JSON report.")
    return Section(
        f"Links ({len(links)})",
        table=Table(["Where", "Text", "Destination", "Flags"], rows, [0.9, 2.4, 4.2, 2.3])
        if rows
        else None,
        notes=notes,
    )


def _evidence(evidence: dict[str, Any]) -> str:
    lines = []
    for key, value in evidence.items():
        if key in {"spf", "dkim", "dmarc"}:
            continue  # shown in the Authentication section
        if key == "examples":
            for example in value:
                lines.append("- " + ", ".join(f"{k}: {show(v)}" for k, v in example.items() if v))
        else:
            lines.append(f"{key}: {show(value)}")
    return _cut("\n".join(lines))


def _signals(signals: list[dict[str, Any]]) -> Section:
    rows = [[s["id"], safe_display(s["message"]), _evidence(s["evidence"])] for s in signals]
    return Section(
        f"Signals ({len(signals)})",
        table=Table(["Signal", "Finding", "Evidence"], rows, [2.4, 3.6, 3.8]) if rows else None,
        notes=[] if rows else ["No signals."],
    )


def _iocs(iocs: list[dict[str, str]]) -> Section:
    rows = []
    for ioc in iocs:
        value = defang_ip(ioc["value"]) if ioc["type"] == "ip" else show(ioc["value"])
        rows.append([ioc["type"], _cut(value, 600), show(ioc["context"])])
    return Section(
        f"Indicators of compromise ({len(iocs)})",
        table=Table(["Type", "Value (defanged)", "Seen in"], rows, [1, 5.4, 3.4]) if rows else None,
        notes=[] if rows else ["No indicators."],
    )


def _parts(parts: list[dict[str, Any]]) -> Section:
    rows = [
        [
            p["path"],
            show(p["content_type"]),
            show(p["filename"]) if p["filename"] else "",
            f"{p['size']:,}" if p["size"] is not None else "",
        ]
        for p in parts
    ]
    return Section(
        "MIME structure",
        table=Table(["Part", "Content type", "File name", "Bytes"], rows, [1, 3, 4, 1.5]),
    )


def build_view(report: dict[str, Any]) -> View:
    ev = report["evidence"]
    verdict = report["verdict"]
    t = verdict["thresholds"]
    why = [
        WhyRow(
            points="decisive" if r["decisive"] else f"{r['score']:+d}",
            rule_id=r["id"],
            title=safe_display(r["title"]),
            severity=r["severity"],
            description=safe_display(r["description"], 1000),
            signals=", ".join(r["signals"]),
        )
        for r in verdict["matched_rules"]
    ]
    summary = [
        ("File", safe_display(ev["source_name"])),
        ("SHA-256", ev["sha256"]),
        ("Size", f"{ev['size']:,} bytes"),
        ("Evidence copy", f"{ev['stored_path']} (read-only)" if ev["stored_path"] else "not kept"),
        ("Analysed", report["analyzed_at"]),
    ]
    settings = report["settings"]
    footer = [
        f"Albireo {report['version']}, report schema {report['schema_version']}. "
        f"{verdict['rules_loaded']} rules loaded.",
        "Links, addresses and IPs are defanged (hxxps://, [.], [@]) so they cannot be opened "
        "by accident. Invisible and control characters are shown as \\uXXXX escapes.",
    ]
    if settings.get("org_domains"):
        footer.append("Your organisation's domains: " + ", ".join(settings["org_domains"]))
    return View(
        title=f"Albireo report: {safe_display(ev['source_name'], 120)}",
        verdict=verdict["verdict"],
        score=verdict["score"],
        thresholds=f"suspicious from {t['suspicious']}, malicious from {t['malicious']}",
        decisive=list(verdict["decisive_rules"]),
        why=why,
        summary=summary,
        sections=[
            _message(report["message"]),
            _auth(report["authentication"]),
            _route(report["route"]),
            _attachments(report["attachments"]),
            _links(report["links"]),
            _signals(report["signals"]),
            _iocs(report.get("iocs", [])),
            _parts(report["parts"]),
        ],
        footer=footer,
    )
