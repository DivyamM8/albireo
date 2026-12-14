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


def public_suffix(domain: str) -> str | None:
    """``mail.example.co.uk`` → ``co.uk``; unknown top-level domains count as one label."""
    d = normalize_domain(domain)
    return _psl().publicsuffix(d) if d else None


# Reserved for documentation and testing (RFC 2606); not in the Public Suffix List.
RESERVED_TLDS = frozenset({"example", "test", "invalid", "localhost"})


def has_known_suffix(domain: str) -> bool:
    """True if the domain ends in a real public suffix (or a reserved test TLD)."""
    d = normalize_domain(domain)
    if not d:
        return False
    if d.rsplit(".", 1)[-1] in RESERVED_TLDS:
        return True
    return _psl().publicsuffix(d, accept_unknown=False) is not None
