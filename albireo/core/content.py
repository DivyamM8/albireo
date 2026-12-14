"""Body checks: links, HTML tricks, lookalike domains and pressure language."""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from functools import cache
from typing import Any

from albireo.core.html import HtmlFindings, analyze_html
from albireo.core.lookalike import (
    OWN_ORGANISATION,
    find_lookalikes,
    mixed_script_labels,
    protected_domains,
)
from albireo.core.parse import ParsedEmail
from albireo.core.urls import Link, inspect_link, urls_in_text
from albireo.data import load_json
from albireo.limits import Limits
from albireo.model import Signal

LINK_SIGNALS: dict[str, str] = {
    "text_mismatch": "A link's visible text shows one domain but the link goes to another.",
    "ip_host": "A link points to a raw IP address instead of a domain name.",
    "obfuscated_ip": "A link hides an IP address in decimal, octal or hex form.",
    "shortener": "A link uses a URL shortener, which hides the real destination.",
    "userinfo": "A link has text before an @ in the address (https://paypal.com@evil.example/); "
    "the real host is after the @.",
    "data_uri": "A link carries its content inline (data: URI) instead of pointing to a site.",
    "script_uri": "A link runs script (javascript: or vbscript:) when clicked.",
    "unusual_scheme": "A link uses an unusual scheme (for example file: or smb:), which can open "
    "local files or leak Windows credentials.",
    "unusual_port": "A link points to an unusual network port.",
    "idn_host": "A link's host uses internationalised (non-ASCII) characters.",
    "wrapped": "A link was rewritten by a security gateway; Albireo shows the real destination.",
}


@dataclass(frozen=True, slots=True)
class PhraseCategory:
    name: str
    patterns: tuple[tuple[str, re.Pattern[str]], ...]


@cache
def phrase_categories() -> tuple[PhraseCategory, ...]:
    out = []
    for name, phrases in load_json("phrases.json")["categories"].items():
        pats = tuple(
            (p, re.compile(rf"(?<![^\W_]){re.escape(p.casefold())}(?![^\W_])")) for p in phrases
        )
        out.append(PhraseCategory(name, pats))
    return tuple(out)


class _Grouper:
    """Collects per-item evidence into one signal per id, with a capped list of examples."""

    def __init__(self, cap: int) -> None:
        self.cap = cap
        self.items: dict[str, tuple[str, list[dict[str, Any]], int]] = {}

    def add(self, signal_id: str, message: str, example: dict[str, Any]) -> None:
        msg, examples, count = self.items.get(signal_id, (message, [], 0))
        if len(examples) < self.cap and example not in examples:
            examples.append(example)
        self.items[signal_id] = (msg, examples, count + 1)

    def signals(self) -> list[Signal]:
        return [
            Signal(sid, msg, {"count": count, "examples": examples})
            for sid, (msg, examples, count) in self.items.items()
        ]


def analyze_content(
    parsed: ParsedEmail,
    header_domains: dict[str, list[str]],
    org_domains: tuple[str, ...],
    limits: Limits,
) -> tuple[dict[str, Any], list[Signal]]:
    """``header_domains`` maps where a domain appeared (from, reply_to, ...) to domains."""
    group = _Grouper(limits.max_examples_per_signal)
    signals: list[Signal] = []
    links: list[Link] = []
    html_summary: list[dict[str, Any]] = []
    texts: list[str] = [parsed.first("Subject") or ""]

    for body in parsed.bodies:
        if body.content_type == "text/html":
            found = analyze_html(body.text, limits)
            if found.elements_capped and "max_html_elements" not in parsed.limits_hit:
                parsed.limits_hit.append("max_html_elements")
            links.extend(Link(r.url, r.text, r.source, body.path) for r in found.links)
            # Bare URLs written as text inside the HTML (not inside <a>).
            linked = {r.url for r in found.links} | {r.text for r in found.links if r.text}
            links.extend(
                Link(u, None, "text", body.path)
                for u in urls_in_text(found.visible_text)
                if u not in linked
            )
            texts.append(found.visible_text)
            html_summary.append(_html_part_summary(body.path, found))
            _html_signals(found, body.path, group)
        else:
            links.extend(Link(u, None, "text", body.path) for u in urls_in_text(body.text))
            texts.append(body.text)

    if len(links) > limits.max_links:
        links = links[: limits.max_links]
        parsed.limits_hit.append("max_links")

    protected = protected_domains(org_domains)
    checked: set[tuple[str, str]] = set()

    def check_domain(domain: str | None, where: str) -> None:
        if not domain or (domain, where) in checked:
            return
        checked.add((domain, where))
        for m in find_lookalikes(domain, protected):
            signal_id = "domain.brand_in_name" if m.kind == "brand_in_name" else "domain.lookalike"
            if m.owner == OWN_ORGANISATION and signal_id == "domain.lookalike":
                signal_id = "domain.lookalike_own"
            group.add(
                signal_id,
                _LOOKALIKE_MESSAGES[signal_id],
                {
                    "domain": m.domain,
                    "where": where,
                    "resembles": m.resembles,
                    "owner": m.owner,
                    "kind": m.kind,
                },
            )
        if mixed := mixed_script_labels(domain):
            group.add(
                "domain.mixed_script",
                "A domain mixes alphabets (for example Latin and Cyrillic) in one label, a "
                "common way to imitate a real domain.",
                {"domain": domain, "where": where, "labels": mixed},
            )

    for where, domains in header_domains.items():
        for d in domains:
            check_domain(d, where)

    for link in links:
        inspect_link(link)
        for flag in link.flags:
            group.add(
                f"url.{flag}",
                LINK_SIGNALS[flag],
                {"url": link.final_url, "text": link.text, "source": link.source},
            )
        check_domain(link.host, "link")

    language = _language(" \n".join(texts), limits)
    for category, phrases in language.items():
        signals.append(
            Signal(
                f"language.{category}",
                _LANGUAGE_MESSAGES.get(category, f"Pressure language ({category})."),
                {"phrases": phrases},
            )
        )

    summary = {
        "links": [link.to_dict() for link in links],
        "html": html_summary,
        "language": language,
    }
    return summary, group.signals() + signals


_LOOKALIKE_MESSAGES = {
    "domain.lookalike": "A domain imitates a known brand's domain.",
    "domain.lookalike_own": "A domain imitates your organisation's own domain.",
    "domain.brand_in_name": "A domain that does not belong to a known brand contains its name.",
}
_LANGUAGE_MESSAGES = {
    "urgency": "The text pressures the reader to act quickly.",
    "credentials": "The text asks the reader to sign in or confirm account details.",
    "payment": "The text talks about payments, transfers or changed bank details.",
}


def _html_part_summary(path: str, found: HtmlFindings) -> dict[str, Any]:
    return {
        "part": path,
        "forms": found.forms,
        "remote_images": found.remote_images,
        "tracking_pixels": found.tracking_pixels[:20],
        "hidden_text_blocks": len(found.hidden_texts),
        "scripts": found.scripts,
        "iframes": found.iframes,
        "embedded_objects": found.embedded_objects,
        "meta_refresh": found.meta_refresh,
        "base_href": found.base_href,
    }


def _html_signals(found: HtmlFindings, part: str, group: _Grouper) -> None:
    for form in found.forms:
        group.add(
            "html.form",
            "The email contains a form; submitting it sends data straight to a server.",
            {"part": part, "action": form["action"], "method": form["method"]},
        )
        if form["has_password"]:
            group.add(
                "html.form_password",
                "A form in the email asks for a password.",
                {"part": part, "action": form["action"]},
            )
    for src in found.tracking_pixels:
        group.add(
            "html.tracking_pixel",
            "A tiny or hidden remote image tells the sender when the email is opened. "
            "Albireo never loads it.",
            {"part": part, "src": src},
        )
    for text in found.hidden_texts:
        group.add(
            "html.hidden_text",
            "Text is hidden from the reader (often to fool filters; newsletters also hide a "
            "preview line this way).",
            {"part": part, "text": text[:200]},
        )
    if found.scripts:
        group.add(
            "html.script",
            "The HTML contains script. Mail clients block it, so its presence is suspicious.",
            {"part": part, "scripts": found.scripts},
        )
    if found.iframes or found.embedded_objects:
        group.add(
            "html.embedded_content",
            "The HTML embeds frames or objects.",
            {"part": part, "iframes": found.iframes, "objects": found.embedded_objects},
        )
    if found.meta_refresh:
        group.add(
            "html.meta_refresh",
            "The HTML redirects automatically to another address.",
            {"part": part, "url": found.meta_refresh},
        )
    if found.base_href:
        group.add(
            "html.base_href",
            "The HTML sets a base address, which changes where relative links go.",
            {"part": part, "href": found.base_href},
        )


def _language(text: str, limits: Limits) -> dict[str, list[str]]:
    folded = unicodedata.normalize("NFKC", text[: limits.max_language_chars]).casefold()
    folded = " ".join(folded.split())
    found: dict[str, list[str]] = {}
    for category in phrase_categories():
        hits = [phrase for phrase, pattern in category.patterns if pattern.search(folded)]
        if hits:
            found[category.name] = hits
    return found
