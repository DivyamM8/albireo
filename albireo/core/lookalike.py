"""Lookalike domains.

Detects typos (paypa1.com), homoglyphs (apple.com spelled with a Cyrillic a), other TLDs
(paypal.co), brand names inside a domain (paypal.com.secure-login.example), and labels
mixing scripts.

Protected domains are the built-in brand list plus your organisation's own domains.
Lookalike characters below are written as \\u escapes so this file contains none.
"""

from __future__ import annotations

import contextlib
import re
import unicodedata
from dataclasses import dataclass
from functools import cache

from albireo.core.headers import brands
from albireo.domains import MAX_LABEL_CHARS, normalize_domain, org_domain, public_suffix

OWN_ORGANISATION = "your organisation"
MIN_TYPO_LABEL = 5
MIN_TOKEN_LABEL = 4

# Characters that look like Latin letters. Values are the Latin skeleton.
_HOMOGLYPHS = str.maketrans(
    {
        # Cyrillic
        "\u0430": "a", "\u0432": "b", "\u0441": "c", "\u0501": "d", "\u0435": "e", "\u04bb": "h",
        "\u0456": "i", "\u0458": "j",
        "\u043a": "k", "\u04cf": "l", "\u043c": "m", "\u043f": "n", "\u043e": "o", "\u0440": "p",
        "\u051b": "q", "\u0433": "r",
        "\u0455": "s", "\u0442": "t", "\u0443": "y", "\u0445": "x", "\u051d": "w", "\u044c": "b",
        "\u0475": "v", "\u04af": "y",
        # Greek
        "\u03b1": "a", "\u03b2": "b", "\u03b5": "e", "\u03b7": "n", "\u03b9": "i", "\u03ba": "k",
        "\u03bd": "v", "\u03bf": "o",
        "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03c7": "x", "\u03c9": "w", "\u03f2": "c",
        # Armenian and Latin lookalikes
        "\u0585": "o", "\u057d": "u", "\u0578": "n", "\u0261": "g", "\u0131": "i", "\u0269": "i",
        "\u0142": "l",
        # Digits and letters people misread
        "0": "o", "1": "l", "i": "l", "|": "l",
    }
)  # fmt: skip
_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"))
_TOKEN_SPLIT = re.compile(r"[.\-_]")
_SCRIPTS = ("LATIN", "CYRILLIC", "GREEK", "ARMENIAN")


@dataclass(frozen=True, slots=True)
class Protected:
    domain: str  # registrable, ASCII form
    label: str  # registrable domain without its public suffix
    owner: str  # brand name or "your organisation"
    generic: bool = False  # an ordinary word: skip the other-TLD and brand-in-name checks


@dataclass(frozen=True, slots=True)
class Match:
    domain: str
    resembles: str
    owner: str
    kind: str  # homoglyph | typo | other_tld | brand_in_name


def to_unicode(domain: str) -> str:
    labels = []
    for label in domain.split("."):
        if label.startswith("xn--") and len(label) <= MAX_LABEL_CHARS:
            with contextlib.suppress(UnicodeError):
                label = label.encode("ascii").decode("idna")
        labels.append(label)
    return ".".join(labels)


def skeleton(text: str) -> str:
    s = unicodedata.normalize("NFKC", text).casefold().translate(_HOMOGLYPHS)
    for a, b in _MULTI:
        s = s.replace(a, b)
    return s


def osa_distance(a: str, b: str, limit: int) -> int:
    """Optimal string alignment distance (adjacent swaps count as 1); stops early past limit."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] = []
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i] + [0] * len(b)
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if i > 1 and j > 1 and ca == b[j - 2] and a[i - 2] == cb:
                cur[j] = min(cur[j], prev2[j - 2] + 1)
        if min(cur) > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _label(registrable: str) -> str:
    suffix = public_suffix(registrable)
    if suffix and registrable.endswith("." + suffix):
        return registrable[: -len(suffix) - 1]
    return registrable.split(".")[0]


def protected_domains(org_domains: tuple[str, ...]) -> tuple[Protected, ...]:
    return _brand_protected() + tuple(
        Protected(d, _label(d), OWN_ORGANISATION) for d in {org_domain(x) for x in org_domains}
    )


@cache
def _brand_protected() -> tuple[Protected, ...]:
    return tuple(
        Protected(d, _label(d), brand.name, _label(d) in brand.generic_labels)
        for brand in brands()
        for d in sorted(brand.domains)
    )


def mixed_script_labels(domain: str) -> list[str]:
    """Labels that mix Latin with Cyrillic, Greek or Armenian letters."""
    out = []
    for label in to_unicode(domain).split("."):
        scripts = set()
        for ch in label:
            if ch.isalpha():
                name = unicodedata.name(ch, "")
                scripts.update(s for s in _SCRIPTS if name.startswith(s))
        if len(scripts) > 1:
            out.append(label)
    return out


def find_lookalikes(domain: str, protected: tuple[Protected, ...]) -> list[Match]:
    host = normalize_domain(domain)
    # A host padded past DNS limits still shows its registrable domain in a mail client,
    # so it is compared like any other (only the slow IDNA step is skipped for it).
    registrable = org_domain(host)
    if not registrable or any(registrable == p.domain for p in protected):
        return []
    label = to_unicode(_label(registrable))
    label_skeleton = skeleton(label)
    tokens = {skeleton(t) for t in _TOKEN_SPLIT.split(to_unicode(host)) if t}
    matches: dict[str, Match] = {}
    for p in protected:
        if p.owner in matches:
            continue
        kind = None
        if label == p.label:
            kind = None if p.generic else "other_tld"
        elif label_skeleton == skeleton(p.label):
            kind = "homoglyph"
        elif len(p.label) >= MIN_TYPO_LABEL:
            limit = 1 if len(p.label) < 10 else 2
            if osa_distance(label_skeleton, skeleton(p.label), limit) <= limit:
                kind = "typo"
        if (
            kind is None
            and not p.generic
            and len(p.label) >= MIN_TOKEN_LABEL
            and skeleton(p.label) in tokens
        ):
            kind = "brand_in_name"
        if kind:
            matches[p.owner] = Match(host, p.domain, p.owner, kind)
    return list(matches.values())
