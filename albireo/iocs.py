"""Indicators of compromise (IOCs): sender addresses, domains, URLs, IPs, file hashes.

Values are defanged by default (``evil[.]com``) so nobody opens them by accident.
Domains that would be harmful to block are left out: free-mail providers, the real
domains of known brands, and your organisation's own domains. Recipients (To, Cc) are
never exported: they are the victims, not indicators.
"""

from __future__ import annotations

import csv
import io
import json
import re
from typing import Any

from albireo import __version__
from albireo.core.lookalike import protected_domains
from albireo.core.received import is_internal
from albireo.domains import is_freemail, org_domain
from albireo.text import defang_ip, defang_text

_CLIPPED = re.compile(r"\.\.\.\[\d+ more characters\]$")
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r")


def extract_iocs(report: dict[str, Any], org_domains: tuple[str, ...] = ()) -> list[dict[str, str]]:
    protected = {p.domain for p in protected_domains(org_domains)}
    out: dict[tuple[str, str], dict[str, str]] = {}

    def add(kind: str, value: str | None, context: str) -> None:
        if value and _CLIPPED.search(value):
            return  # shortened for the report: it would match nothing in a blocklist
        if value and (kind, value) not in out:
            out[(kind, value)] = {"type": kind, "value": value, "context": context}

    def add_domain(domain: str | None, context: str) -> None:
        if not domain:
            return
        registrable = org_domain(domain)
        if registrable in protected or is_freemail(domain):
            return
        add("domain", domain, context)

    msg = report["message"]
    for field, context in (("from", "From"), ("reply_to", "Reply-To")):
        for addr in msg.get(field) or []:
            add("email", addr["address"], context)
            add_domain(addr["domain"], context)
    if rp := msg.get("return_path"):
        add("email", rp["address"], "Return-Path")
        add_domain(rp["domain"], "Return-Path")

    if (ip := report["route"].get("origin_ip")) and not is_internal(ip):
        add("ip", ip, "earliest external IP in the server path")

    for link in report.get("links") or []:
        if link.get("scheme") not in {"http", "https", "ftp"}:
            continue
        host_org = link.get("org_domain")
        if host_org in protected:
            continue
        context = f"link ({link['source']})"
        add("url", link["final_url"], context)
        if "ip_host" in link.get("flags", []):
            add("ip", link["host"], context)
        else:
            add_domain(link.get("host"), context)

    def walk(attachments: list[dict[str, Any]]) -> None:
        for att in attachments:
            label = att.get("label") or att.get("name") or "attachment"
            if att.get("name"):
                add("filename", att["name"], f"attachment, real type {att.get('detected_type')}")
            for kind in ("sha256", "sha1", "md5"):
                if att.get(kind):
                    add(kind, att[kind], label)
            walk(att.get("members") or [])

    walk(report.get("attachments") or [])
    return list(out.values())


def defang_iocs(iocs: list[dict[str, str]]) -> list[dict[str, str]]:
    def one(ioc: dict[str, str]) -> dict[str, str]:
        value = ioc["value"]
        if ioc["type"] == "ip":
            value = defang_ip(value)
        elif ioc["type"] in {"domain", "url", "email", "filename"}:
            value = defang_text(value)
        return {**ioc, "value": value, "context": defang_text(ioc["context"])}

    return [one(i) for i in iocs]


def _cell(text: str) -> str:
    """Stop spreadsheets from treating a value from the email as a formula."""
    return "'" + text if text.startswith(_FORMULA_START) else text


def to_csv(iocs: list[dict[str, str]]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_ALL, lineterminator="\n")
    writer.writerow(["type", "value", "context"])
    for ioc in iocs:
        writer.writerow([ioc["type"], _cell(ioc["value"]), _cell(ioc["context"])])
    return buf.getvalue()


def to_json(iocs: list[dict[str, str]], report: dict[str, Any], defanged: bool) -> str:
    verdict = report.get("verdict") or {}
    document = {
        "tool": "albireo",
        "version": __version__,
        "email_sha256": report["evidence"]["sha256"],
        "verdict": verdict.get("verdict"),
        "score": verdict.get("score"),
        "defanged": defanged,
        "iocs": iocs,
    }
    return json.dumps(document, indent=2, ensure_ascii=True) + "\n"
