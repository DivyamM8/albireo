import pytest

from albireo.core.lookalike import (
    find_lookalikes,
    mixed_script_labels,
    osa_distance,
    protected_domains,
    skeleton,
)

PROTECTED = protected_domains(("northwind-books.example",))


def _kinds(domain):
    return {(m.owner, m.kind) for m in find_lookalikes(domain, PROTECTED)}


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("paypa1.com", ("PayPal", "homoglyph")),
        ("rnicrosoft.com", ("Microsoft", "homoglyph")),
        ("xn--pple-43d.com", ("Apple", "homoglyph")),
        ("paypall.com", ("PayPal", "typo")),
        ("pyapal.com", ("PayPal", "typo")),
        ("paypal.co", ("PayPal", "other_tld")),
        ("secure-paypal.example", ("PayPal", "brand_in_name")),
        ("paypal.com.account-review.example", ("PayPal", "brand_in_name")),
        ("northwind-b00ks.example", ("your organisation", "homoglyph")),
        ("northwnd-books.example", ("your organisation", "typo")),
    ],
)
def test_detects(domain, expected):
    assert expected in _kinds(domain)


@pytest.mark.parametrize(
    "domain",
    [
        "paypal.com",
        "www.paypal.com",
        "amazon.co.uk",
        "gmail.com",
        "googleapis.com",
        "office-depot.com",
        "northwind-books.example",
        "dhl-express.example",  # labels shorter than 4 letters are not matched inside names
    ],
)
def test_ignores(domain):
    assert _kinds(domain) == set()


def test_skeleton_and_distance():
    assert skeleton("\u0440\u0430y\u0440\u0430l") == skeleton("paypal")
    assert osa_distance("paypal", "pyapal", 2) == 1
    assert osa_distance("abcdef", "uvwxyz", 1) == 2  # stops early past the limit


def test_mixed_script():
    assert mixed_script_labels("xn--pple-43d.com") == ["\u0430pple"]
    assert mixed_script_labels("apple.com") == []
    assert mixed_script_labels("xn--80ak6aa92e.com") == []  # all-Cyrillic label is not mixed
