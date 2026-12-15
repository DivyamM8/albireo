"""Self-contained HTML report: one file, no JavaScript, nothing loaded from anywhere.

Jinja's autoescaping escapes every value; values from the email were already made
visible-safe and defanged by :mod:`albireo.present`. No value becomes a link. A
Content-Security-Policy in the page allows only its own stylesheet (by hash), so even
a mistake in escaping could not run a script or load a remote resource.
"""

from __future__ import annotations

import base64
import hashlib
from functools import cache
from importlib.resources import files
from typing import Any

from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape
from markupsafe import Markup

from albireo.present import build_view


@cache
def environment() -> Environment:
    return Environment(
        loader=PackageLoader("albireo", "templates"),
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


@cache
def stylesheet() -> str:
    css = (files("albireo") / "static" / "style.css").read_text(encoding="utf-8")
    if "</" in css:
        raise ValueError("style.css must not contain '</'")
    return css


def render_html(report: dict[str, Any]) -> str:
    style = stylesheet()
    digest = base64.b64encode(hashlib.sha256(style.encode("utf-8")).digest()).decode("ascii")
    return (
        environment()
        .get_template("standalone.html")
        .render(
            view=build_view(report),
            style=Markup(style),  # noqa: S704  # nosec B704 (our own packaged file, checked above)
            style_hash=f"sha256-{digest}",
        )
    )
