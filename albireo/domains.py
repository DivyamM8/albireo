"""Domain normalisation and registrable ("organisational") domains."""

from __future__ import annotations

from functools import cache

from publicsuffixlist import PublicSuffixList

from albireo.data import load_json


@cache
def _psl() -> PublicSuffixList:
    # Uses the list bundled with the package: no network access.
    return PublicSuffixList()


def normalize_domain(domain: str) -> str:
    """Lower-case, strip dots and convert to the ASCII (punycode) form where possible."""
    d = domain.strip().strip(".").lower()
    if not d:
        return d
    try:
        return d.encode("idna").decode("ascii")
    except UnicodeError:
        return d


def org_domain(domain: str) -> str:
    """The registrable domain: ``mail.news.example.co.uk`` → ``example.co.uk``."""
    d = normalize_domain(domain)
    if not d or d.startswith("["):  # empty or an address literal like [192.0.2.1]
        return d
    return _psl().privatesuffix(d) or d


def is_freemail(domain: str) -> bool:
    return org_domain(domain) in _freemail()


@cache
def _freemail() -> frozenset[str]:
    return frozenset(load_json("freemail.json")["domains"])
