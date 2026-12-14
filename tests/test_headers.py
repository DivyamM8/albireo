import base64

from albireo.core.headers import analyze_headers, parse_address_list
from albireo.core.parse import parse_email
from albireo.limits import DEFAULT_LIMITS


def _signals(*headers: str) -> set[str]:
    data = ("\r\n".join([*headers, "Message-ID: <1@x.example>"]) + "\r\n\r\nx\r\n").encode()
    _, signals = analyze_headers(parse_email(data, DEFAULT_LIMITS))
    return {s.id for s in signals}


def test_org_domain_handles_multi_label_suffixes():
    [a] = parse_address_list("Bank <alerts@mail.bank.co.uk>")
    assert a.org_domain == "bank.co.uk"


def test_encoded_display_name_cannot_inject_addresses():
    # The encoded word decodes to '", evil@attacker.example, "' but must stay one display name.
    raw = "=?utf-8?q?=22=2C_evil=40attacker=2Eexample=2C_=22?= <real@x.example>"
    addrs = parse_address_list(raw)
    assert [a.address for a in addrs] == ["real@x.example"]


def test_brand_match_needs_whole_words():
    assert "header.display_name.brand_mismatch" not in _signals(
        'From: "Pineapple Co" <a@x.example>'
    )
    assert "header.display_name.brand_mismatch" in _signals('From: "Apple ID" <a@x.example>')


def test_brand_on_its_own_domain_is_fine():
    assert "header.display_name.brand_mismatch" not in _signals(
        "From: PayPal <service@mail.paypal.com>"
    )


def test_fullwidth_brand_name_is_normalised():
    fullwidth = base64.b64encode(
        "\uff30\uff41\uff59\uff30\uff41\uff4c".encode()
    ).decode()  # "PayPal" in fullwidth letters
    assert "header.display_name.brand_mismatch" in _signals(
        f"From: =?utf-8?b?{fullwidth}?= <a@x.example>"
    )


def test_multiple_and_duplicate_from():
    ids = _signals("From: a@x.example, b@y.example", "From: c@z.example")
    assert {"header.from.multiple", "header.from.duplicate"} <= ids


def test_unparseable_from():
    assert "header.from.unparseable" in _signals("From: not an address")


def test_return_path_null_sender_is_ignored():
    assert "header.return_path.domain_mismatch" not in _signals(
        "Return-Path: <>", "From: a@x.example"
    )
