"""Domain normalisation and registrable ("organisational") domains."""

from __future__ import annotations

from functools import cache, lru_cache

from publicsuffixlist import PublicSuffixList

from albireo.data import load_json


@cache
def _psl() -> PublicSuffixList:
    # Uses the list bundled with the package: no network access.
    return PublicSuffixList()


MAX_DOMAIN_CHARS = 253
MAX_LABEL_CHARS = 63


def is_valid_length(domain: str) -> bool:
    """DNS limits: 253 characters in all, 63 per label."""
    return len(domain) <= MAX_DOMAIN_CHARS and all(
        len(label) <= MAX_LABEL_CHARS for label in domain.split(".")
    )


@lru_cache(maxsize=8192)
def normalize_domain(domain: str) -> str:
    """Lower-case, strip dots and convert to the ASCII (punycode) form where possible.

    A name longer than DNS allows cannot be a real host, so it is not IDNA-encoded
    (Python's encoder is slow on huge labels: a crafted email could stall analysis).
    """
    d = domain.strip().strip(".").lower()
    if not d or not is_valid_length(d):
        return d
    try:
        return d.encode("idna").decode("ascii")
    except UnicodeError:
        return d


@lru_cache(maxsize=8192)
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
