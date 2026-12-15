"""Plain-text report for the terminal. Every value from the email is escaped and defanged."""

from __future__ import annotations

from typing import Any

from albireo.text import defang_ip, safe_display, show

LINKS_SHOWN = 25


def _addr(a: dict[str, Any]) -> str:
    name = f'"{show(a["display_name"])}" ' if a["display_name"] else ""
    return f"{name}<{show(a['address'])}>"


ADDRESSES_SHOWN = 20


def _addresses(msg: dict[str, Any], field_name: str) -> str:
    addrs = msg.get(field_name) or []
    total = (msg.get("address_counts") or {}).get(field_name, len(addrs))
    text = ", ".join(_addr(a) for a in addrs[:ADDRESSES_SHOWN])
    if total > ADDRESSES_SHOWN:
        text += f" ... and {total - ADDRESSES_SHOWN} more"
    return text


def _duration(seconds: float | None) -> str:
    if seconds is None:
        return ""
    sign = "-" if seconds < 0 else "+"
    s = abs(int(seconds))
    h, rem = divmod(s, 3600)
    m, sec = divmod(rem, 60)
    return (
        f"{sign}{h}h{m:02d}m{sec:02d}s" if h else f"{sign}{m}m{sec:02d}s" if m else f"{sign}{sec}s"
    )


def _attachment(w, att: dict[str, Any], indent: str) -> None:
    name = show(att.get("name") or att.get("label") or "?")
    inline = " (inline)" if att.get("inline") else ""
    size = f"{att['size']:,} bytes" if att.get("size") is not None else "size unknown"
    w(f"{indent}{name}{inline}  {size}  real type: {att.get('detected_type', 'not read')}")
    if att.get("sha256"):
        w(f"{indent}  sha256 {att['sha256']}")
    if att.get("categories"):
        w(f"{indent}  risky: {', '.join(att['categories'])}")
    office = att.get("office")
    if office:
        bits = [k for k in ("vba_macros", "xlm_macros", "encrypted") if office.get(k)]
        if office.get("autoexec"):
            bits.append("runs on open: " + ", ".join(show(a) for a in office["autoexec"]))
        if office.get("event_handlers"):
            bits.append("event macros: " + ", ".join(show(a) for a in office["event_handlers"]))
        if bits:
            w(f"{indent}  office: {'; '.join(bits)}")
    pdf = att.get("pdf")
    if pdf and pdf.get("flags"):
        w(f"{indent}  pdf: {', '.join(pdf['flags'])}")
    for text in att.get("qr_codes") or (pdf or {}).get("qr_codes") or []:
        w(f"{indent}  QR code: {show(text)}")
    archive = att.get("archive")
    if archive:
        extra = " (password-protected)" if archive.get("encrypted") else ""
        w(f"{indent}  archive: {archive['member_count']} file(s){extra}")
        for member in (att.get("members") or [])[:20]:
            _attachment(w, member, indent + "    ")


_WHY_LIMIT = 10


def _verdict(w: Any, verdict: dict[str, Any]) -> None:
    t = verdict["thresholds"]
    w(
        f"VERDICT: {verdict['verdict'].upper()}  (score {verdict['score']}; "
        f"suspicious from {t['suspicious']}, malicious from {t['malicious']})"
    )
    if verdict["decisive_rules"]:
        w("  Decisive: " + ", ".join(verdict["decisive_rules"]) + " (malicious whatever the score)")
    rules = verdict["matched_rules"]
    if rules:
        w("  Why:")
        for rule in rules[:_WHY_LIMIT]:
            mark = "decisive" if rule["decisive"] else f"{rule['score']:+d}"
            w(f"    {mark:>8}  {rule['id']:<9} {safe_display(rule['title'])}")
        if len(rules) > _WHY_LIMIT:
            w(f"    ... and {len(rules) - _WHY_LIMIT} more rules (see --json)")
    else:
        w("  No rule matched.")
    w("")


def render(report: dict[str, Any]) -> str:
    out: list[str] = []
    w = out.append
    ev = report["evidence"]
    msg = report["message"]

    w(f"Albireo {report['version']}: analysis of {safe_display(ev['source_name'])}")
    w(f"  SHA-256   {ev['sha256']}")
    w(f"  Size      {ev['size']:,} bytes")
    w(f"  Stored    {ev['stored_path'] + ' (read-only)' if ev['stored_path'] else 'not stored'}")
    w("")
    _verdict(w, report["verdict"])
    w("Message")
    w(f"  Subject      {show(msg['subject'] or '(none)')}")
    w(f"  From         {_addresses(msg, 'from') or '(none)'}")
    if msg["reply_to"]:
        w(f"  Reply-To     {_addresses(msg, 'reply_to')}")
    if msg["return_path"]:
        w(f"  Return-Path  {_addr(msg['return_path'])}")
    w(f"  Date         {show(msg['date'] or '(none)')}")
    w(f"  Message-ID   {show(msg['message_id'] or '(none)')}")
    w("")

    auth = report["authentication"]
    ids = ", ".join(show(i) for i in auth["trusted_authserv_ids"]) or "none"
    w(f"Authentication  (trusted: {ids}; basis: {auth['basis']})")
    spf = auth["spf"]
    w(
        f"  SPF    {spf['result']:<10}{'domain ' + show(spf['domain']) if spf['domain'] else ''}"
        if spf
        else "  SPF    (not recorded)"
    )
    if auth["dkim"]:
        for d in auth["dkim"]:
            aligned = "" if d["aligned"] is None else ("aligned" if d["aligned"] else "NOT aligned")
            signer = f"d={show(d['domain'])} " if d["domain"] else ""
            w(f"  DKIM   {d['result']:<10}{signer}{aligned}".rstrip())
    else:
        w("  DKIM   (not recorded)")
    if auth.get("dkim_count", 0) > len(auth["dkim"]):
        w(f"         ... {auth['dkim_count'] - len(auth['dkim'])} more DKIM results not listed")
    if auth.get("headers_count", 0) > len(auth["headers"]):
        w(
            f"  {auth['headers_count']} Authentication-Results headers; the first "
            f"{len(auth['headers'])} are in the JSON report"
        )
    dmarc = auth["dmarc"]
    w(f"  DMARC  {dmarc['result']}" if dmarc else "  DMARC  (not recorded)")
    w("")

    route = report["route"]
    w("Server path (oldest first)")
    if not route["hops"]:
        w("  (no Received headers)")
    for hop in route["hops"]:
        ips = ", ".join(
            defang_ip(i["ip"]) + (" internal" if i["internal"] else "") for i in hop["from_ips"]
        )
        src = show(hop["from_host"] or "?") + (f" [{ips}]" if ips else "")
        w(
            f"  #{hop['index']:<2} {hop['timestamp'] or '(no time)':<25} "
            f"{src} -> {show(hop['by_host'] or '?')} {_duration(hop['delay_seconds'])}".rstrip()
        )
    if route["origin_ip"]:
        w(f"  Earliest external IP: {defang_ip(route['origin_ip'])} (lower hops can be forged)")
    w("")

    w("MIME parts")
    for p in report["parts"]:
        name = f"  {show(p['filename'])}" if p["filename"] else ""
        size = f"  {p['size']:,} bytes" if p["size"] is not None else ""
        w(f"  {p['path']:<6} {show(p['content_type'])}{name}{size}")
    w("")

    attachments = report["attachments"]
    w(f"Attachments ({len(attachments)})")
    for att in attachments:
        _attachment(w, att, indent="  ")
    w("")

    links = report["links"]
    w(f"Links ({len(links)})")
    for link in links[:LINKS_SHOWN]:
        text = f'"{show(link["text"])}" ' if link["text"] else ""
        wrapped = (
            f"  (unwrapped from {', '.join(link['wrapped_by'])})" if link["wrapped_by"] else ""
        )
        w(f"  [{link['source']}] {text}-> {show(link['final_url'])}{wrapped}")
        if flags := [f for f in link["flags"] if f != "wrapped"]:
            w(f"      flags: {', '.join(flags)}")
    if len(links) > LINKS_SHOWN:
        w(f"  ... {len(links) - LINKS_SHOWN} more in the JSON report")
    w("")

    signals = report["signals"]
    w(f"Signals ({len(signals)})")
    for s in signals:
        w(f"  {s['id']}")
        w(f"      {s['message']}")
        for key, value in s["evidence"].items():
            if key in {"spf", "dkim", "dmarc"}:
                continue  # already shown in the Authentication section
            if key == "examples":
                for example in value:
                    w("      - " + ", ".join(f"{k}: {show(v)}" for k, v in example.items() if v))
            else:
                w(f"      {key}: {show(value)}")
    w("")
    if report["settings"]["org_domains"]:
        w("Your organisation's domains: " + ", ".join(report["settings"]["org_domains"]))
    iocs = report.get("iocs", [])
    if iocs:
        w(f"Indicators (IOCs): {len(iocs)}; export them with --iocs FILE.csv or FILE.json")
    return "\n".join(out) + "\n"
