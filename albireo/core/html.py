"""HTML body analysis. The HTML is parsed as text and never rendered.

No script runs, no image or style sheet loads, and no URL is fetched: remote
images are recorded, never requested.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from bs4 import BeautifulSoup
from bs4.element import Tag

from albireo.limits import Limits

HIDDEN_TEXT_MIN_CHARS = 15
_STYLE_HIDDEN = (
    re.compile(r"display:none"),
    re.compile(r"visibility:hidden"),
    re.compile(r"(?<![-\w])font-size:0(?:\.0+)?(?:px|pt|em|rem|%)?(?:;|$|!)"),
    re.compile(r"(?<![-\w])opacity:0(?:\.0+)?(?:;|$|!)"),
)
_STYLE_COLLAPSED = re.compile(r"(?<![-\w])(?:max-)?height:0(?:px)?(?:;|$|!)")
_STYLE_DIM = re.compile(r"(?<![-\w])(width|height):(\d+(?:\.\d+)?)px")
_META_REFRESH_URL = re.compile(r"url\s*=\s*['\"]?([^'\"\s]+)", re.IGNORECASE)


@dataclass(slots=True)
class RawLink:
    url: str
    text: str | None
    source: str  # html:a, html:area, html:form, html:meta-refresh, html:iframe


@dataclass(slots=True)
class HtmlFindings:
    links: list[RawLink] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    tracking_pixels: list[str] = field(default_factory=list)
    remote_images: int = 0
    hidden_texts: list[str] = field(default_factory=list)
    scripts: int = 0
    iframes: int = 0
    embedded_objects: int = 0
    meta_refresh: str | None = None
    base_href: str | None = None
    visible_text: str = ""
    elements_capped: bool = False


def _style(tag: Tag) -> str:
    value = tag.get("style")
    return re.sub(r"\s+", "", str(value)).lower() if value else ""


def _is_hidden(tag: Tag) -> bool:
    if tag.has_attr("hidden"):
        return True
    style = _style(tag)
    if not style:
        return False
    if any(p.search(style) for p in _STYLE_HIDDEN):
        return True
    return bool(_STYLE_COLLAPSED.search(style) and "overflow:hidden" in style)


def _dimension(tag: Tag, name: str) -> float | None:
    raw = str(tag.get(name, "")).strip().lower().removesuffix("px")
    try:
        if raw:
            return float(raw)
    except ValueError:
        pass
    for prop, value in _STYLE_DIM.findall(_style(tag)):
        if prop == name:
            return float(value)
    return None


def _is_remote(src: str) -> bool:
    s = src.strip().lower()
    return s.startswith(("http://", "https://", "//"))


def analyze_html(html: str, limits: Limits) -> HtmlFindings:
    found = HtmlFindings()
    soup = BeautifulSoup(html, "html.parser")
    hidden_roots: list[Tag] = []
    hidden_ids: set[int] = set()

    for count, tag in enumerate(soup.find_all(True)):
        if count >= limits.max_html_elements:
            found.elements_capped = True
            break
        name = tag.name.lower()
        if id(tag) not in hidden_ids and _is_hidden(tag):
            hidden_roots.append(tag)
            hidden_ids.add(id(tag))
            hidden_ids.update(id(d) for d in tag.find_all(True))
            text = tag.get_text(" ", strip=True)
            if len(text) >= HIDDEN_TEXT_MIN_CHARS:
                found.hidden_texts.append(text[:300])

        if name in {"a", "area"} and tag.get("href") is not None:
            text = tag.get_text(" ", strip=True)
            if not text and (img := tag.find("img")):
                text = f"[image: {img.get('alt', '')}]".strip()
            found.links.append(RawLink(str(tag["href"]), text or None, f"html:{name}"))
        elif name == "form":
            action = str(tag.get("action", "")).strip()
            has_password = tag.find("input", attrs={"type": re.compile("^password$", re.I)})
            fields = [
                str(i.get("name") or i.get("type") or "")
                for i in tag.find_all(["input", "select", "textarea"])
            ][:20]
            found.forms.append(
                {
                    "action": action or None,
                    "method": str(tag.get("method", "get")).lower(),
                    "has_password": has_password is not None,
                    "fields": fields,
                }
            )
            if action:
                found.links.append(RawLink(action, None, "html:form"))
        elif name == "img":
            src = str(tag.get("src", "")).strip()
            if src and _is_remote(src):
                found.remote_images += 1
                w, h = _dimension(tag, "width"), _dimension(tag, "height")
                tiny = (w is not None and w <= 1) or (h is not None and h <= 1)
                if tiny or _is_hidden(tag):
                    found.tracking_pixels.append(src)
        elif name == "script":
            found.scripts += 1
        elif name in {"iframe", "frame"}:
            found.iframes += 1
            if src := str(tag.get("src", "")).strip():
                found.links.append(RawLink(src, None, "html:iframe"))
        elif name in {"object", "embed", "applet"}:
            found.embedded_objects += 1
        elif name == "meta" and str(tag.get("http-equiv", "")).lower() == "refresh":
            if m := _META_REFRESH_URL.search(str(tag.get("content", ""))):
                found.meta_refresh = m.group(1)
                found.links.append(RawLink(m.group(1), None, "html:meta-refresh"))
        elif name == "base" and tag.get("href"):
            found.base_href = str(tag["href"])

    # Visible text: drop what a reader would not see, then flatten.
    for tag in hidden_roots:
        tag.decompose()
    for tag in soup.find_all(["script", "style", "head", "title", "template", "noscript"]):
        tag.decompose()
    found.visible_text = " ".join(soup.get_text(" ").split())
    return found
