from albireo.text import decode_header_value, defang_ip, defang_text, safe_display


def test_decodes_encoded_words():
    assert decode_header_value("=?utf-8?b?w4Rww7Zs?=") == "Äpöl"


def test_bad_charset_keeps_raw_text():
    assert decode_header_value("=?x-unknown?q?abc?=") == "=?x-unknown?q?abc?="


def test_unfolds():
    assert decode_header_value("a\r\n\tb") == "a b"


def test_safe_display_escapes_terminal_and_bidi_controls():
    out = safe_display("x\x1b[31my‮z​")
    assert "\x1b" not in out and "‮" not in out and "​" not in out
    assert out == "x\\u001b[31my\\u202ez\\u200b"


def test_safe_display_truncates():
    assert safe_display("a" * 10, max_len=4) == "aaaa…"


def test_defang_text():
    assert defang_text("see https://evil.com/x or mail bob@evil.co.uk") == (
        "see hxxps[://]evil[.]com/x or mail bob[@]evil[.]co[.]uk"
    )
    assert defang_text("from 203.0.113.9") == "from 203[.]0[.]113[.]9"
    assert defang_text("plain words, no hosts.") == "plain words, no hosts."


def test_defang_is_idempotent():
    once = defang_text("evil.com")
    assert defang_text(once) == once


def test_defang_ip():
    assert defang_ip("2001:db8::1") == "2001[:]db8[:][:]1"
