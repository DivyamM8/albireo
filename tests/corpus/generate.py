"""Build the synthetic email corpus in tests/corpus/samples/.

Every sample is made up. Senders use real brand names (that is what phishing
imitates) or .example domains. IP addresses come from documentation ranges
(RFC 5737), and nothing here is live malware.

    python tests/corpus/generate.py      # rewrite the samples

tests/test_corpus.py fails if the committed samples drift from this script.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
from pathlib import Path

SAMPLES_DIR = Path(__file__).parent / "samples"

RCPT = "reader@recipient.example"
MX = "mx.recipient.example"


@dataclass(frozen=True)
class Sample:
    name: str
    description: str
    raw: bytes
    expect: frozenset[str]
    forbid: frozenset[str] = frozenset()


def _eml(headers: list[str], body: str) -> bytes:
    text = "\n".join(headers) + "\n\n" + body.strip("\n") + "\n"
    return text.replace("\n", "\r\n").encode("utf-8")


def _final_hops(from_host: str, ip: str, smtp_id: str, when: str) -> list[str]:
    """The two Received headers your own mail system adds (newest first)."""
    return [
        f"Received: from {MX} (localhost [127.0.0.1])\n\tby mailstore.recipient.example "
        f"(Dovecot) with LMTP id L{smtp_id}\n\tfor <{RCPT}>; {when}",
        f"Received: from {from_host} ({from_host} [{ip}])\n\tby {MX} (Postfix) with ESMTPS "
        f"id {smtp_id}\n\tfor <{RCPT}>; {when}",
    ]


_PLAIN = ["MIME-Version: 1.0", 'Content-Type: text/plain; charset="utf-8"']


def legit_newsletter() -> Sample:
    headers = [
        "Return-Path: <bounces@news.northwind-books.example>",
        f"Delivered-To: {RCPT}",
        f"Received: from {MX} (localhost [127.0.0.1])\n\tby mailstore.recipient.example "
        f"(Dovecot) with LMTP id LnW1\n\tfor <{RCPT}>; Tue, 02 Jun 2026 09:15:06 +0000",
        f"Authentication-Results: {MX};\n"
        "\tspf=pass (sender IP is 198.51.100.20) smtp.mailfrom=news.northwind-books.example;\n"
        "\tdkim=pass header.d=northwind-books.example header.s=nw2026;\n"
        "\tdmarc=pass (p=reject) header.from=northwind-books.example",
        "Received: from mail.northwind-books.example (mail.northwind-books.example "
        f"[198.51.100.20])\n\tby {MX} (Postfix) with ESMTPS id 4Xk2LmQ7\n\tfor <{RCPT}>; "
        "Tue, 02 Jun 2026 09:15:04 +0000",
        "Received: from app01.internal.northwind-books.example (app01 [10.1.2.3])\n"
        "\tby mail.northwind-books.example (Postfix) with ESMTP id 9F1A\n"
        f"\tfor <{RCPT}>; Tue, 02 Jun 2026 09:15:01 +0000",
        "From: Northwind Books <news@northwind-books.example>",
        f"To: {RCPT}",
        "Subject: Your June reading list",
        "Date: Tue, 02 Jun 2026 09:15:00 +0000",
        "Message-ID: <20260602091500.1234@northwind-books.example>",
        "MIME-Version: 1.0",
        'Content-Type: multipart/alternative; boundary="nw-boundary"',
    ]
    body = """
--nw-boundary
Content-Type: text/plain; charset="utf-8"

Hello reader, here are five books we think you will enjoy this month.

--nw-boundary
Content-Type: text/html; charset="utf-8"

<html><body>
<p>Hello reader, here are five books we think you will enjoy this month.</p>
</body></html>

--nw-boundary--
"""
    return Sample(
        "legit_newsletter",
        "A normal newsletter: SPF, DKIM and DMARC pass and are aligned; sane server path.",
        _eml(headers, body),
        expect=frozenset({"auth.spf.pass", "auth.dkim.pass", "auth.dmarc.pass"}),
        forbid=frozenset(
            {
                "header.reply_to.domain_mismatch",
                "header.return_path.domain_mismatch",
                "header.display_name.brand_mismatch",
                "header.display_name.embedded_address",
                "auth.dkim.unaligned",
                "auth.results.conflicting",
                "received.time_backwards",
                "header.date.future",
            }
        ),
    )


def display_name_spoof() -> Sample:
    when = "Wed, 03 Jun 2026 14:02:11 +0000"
    hops = _final_hops("mail-sor-f41.google.com", "203.0.113.41", "7QpT2", when)
    headers = [
        "Return-Path: <secure.alerts1987@gmail.com>",
        hops[0],
        f"Authentication-Results: {MX};\n"
        "\tspf=pass smtp.mailfrom=gmail.com;\n"
        "\tdkim=pass header.d=gmail.com header.s=20230601;\n"
        "\tdmarc=pass header.from=gmail.com",
        hops[1],
        'From: "PayPal Support" <secure.alerts1987@gmail.com>',
        "Reply-To: <billing-help@paypal-resolution-center.example>",
        f"To: {RCPT}",
        "Subject: Your account has been limited",
        "Date: Wed, 03 Jun 2026 14:02:05 +0000",
        "Message-ID: <CAF8x=Yq1@mail.gmail.com>",
        *_PLAIN,
    ]
    return Sample(
        "display_name_spoof",
        "Display name says PayPal; the address is a free Gmail account; replies go elsewhere.",
        _eml(headers, "We noticed unusual activity. Confirm your details within 24 hours."),
        expect=frozenset(
            {
                "header.display_name.brand_mismatch",
                "header.from.freemail",
                "header.reply_to.domain_mismatch",
                "auth.dmarc.pass",
            }
        ),
        forbid=frozenset({"auth.dkim.unaligned", "auth.results.conflicting"}),
    )


def bec_reply_to() -> Sample:
    when = "Thu, 04 Jun 2026 07:41:30 +0000"
    hops = _final_hops("mail.northwind-books.example", "198.51.100.20", "Bq91", when)
    headers = [
        "Return-Path: <ceo@northwind-books.example>",
        hops[0],
        f"Authentication-Results: {MX};\n"
        "\tspf=pass smtp.mailfrom=northwind-books.example;\n"
        "\tdkim=pass header.d=northwind-books.example header.s=nw2026;\n"
        "\tdmarc=pass header.from=northwind-books.example",
        hops[1],
        'From: "Dana Whitfield" <ceo@northwind-books.example>',
        "Reply-To: Dana Whitfield <dana.whitfield.ceo@outlook.com>",
        f"To: {RCPT}",
        "Subject: Urgent wire transfer before noon",
        "Date: Thu, 04 Jun 2026 07:41:22 +0000",
        "Message-ID: <a1b2c3@northwind-books.example>",
        *_PLAIN,
    ]
    return Sample(
        "bec_reply_to",
        "Business email compromise pattern: real company sender, replies diverted to Outlook.com.",
        _eml(headers, "I need you to process a payment today. Reply only to this email."),
        expect=frozenset({"header.reply_to.domain_mismatch", "header.reply_to.freemail"}),
        forbid=frozenset({"header.display_name.brand_mismatch", "header.from.freemail"}),
    )


def auth_fail() -> Sample:
    when = "Fri, 05 Jun 2026 22:10:44 +0000"
    hops = _final_hops("vps-221.cheap-hosting.example", "203.0.113.99", "Zz04", when)
    headers = [
        "Return-Path: <service@paypal.com>",
        hops[0],
        f"Authentication-Results: {MX};\n"
        "\tspf=fail (sender IP is 203.0.113.99) smtp.mailfrom=paypal.com;\n"
        "\tdkim=none (message not signed);\n"
        "\tdmarc=fail (p=REJECT) header.from=paypal.com",
        hops[1],
        "From: PayPal <service@paypal.com>",
        f"To: {RCPT}",
        "Subject: Receipt for your payment",
        "Date: Fri, 05 Jun 2026 22:10:40 +0000",
        "Message-ID: <x9@vps-221.cheap-hosting.example>",
        *_PLAIN,
    ]
    return Sample(
        "auth_fail",
        "Claims to be paypal.com but SPF and DMARC fail and there is no DKIM signature.",
        _eml(headers, "You sent a payment of $899.00. If this was not you, call us now."),
        expect=frozenset(
            {
                "auth.spf.fail",
                "auth.dkim.none",
                "auth.dmarc.fail",
                "header.message_id.domain_mismatch",
            }
        ),
        forbid=frozenset({"header.display_name.brand_mismatch"}),
    )


def forged_auth_results() -> Sample:
    when = "Sat, 06 Jun 2026 03:00:09 +0000"
    hops = _final_hops("relay.billing-notice.example", "203.0.113.7", "Fg55", when)
    headers = [
        "Return-Path: <bounce@billing-notice.example>",
        hops[0],
        f"Authentication-Results: {MX};\n"
        "\tspf=softfail smtp.mailfrom=billing-notice.example;\n"
        "\tdkim=none;\n"
        "\tdmarc=fail header.from=microsoft.com",
        hops[1],
        # Written by the sender, before the message reached the recipient's server:
        "Authentication-Results: mx.microsoft.com;\n"
        "\tspf=pass smtp.mailfrom=microsoft.com;\n"
        "\tdkim=pass header.d=microsoft.com;\n"
        "\tdmarc=pass header.from=microsoft.com",
        'From: "Microsoft 365" <no-reply@microsoft.com>',
        f"To: {RCPT}",
        "Subject: Your password expires today",
        "Date: Sat, 06 Jun 2026 03:00:01 +0000",
        "Message-ID: <q7@billing-notice.example>",
        *_PLAIN,
    ]
    return Sample(
        "forged_auth_results",
        "A fake 'all pass' Authentication-Results header below the real one, which fails.",
        _eml(headers, "Keep your current password: sign in within 24 hours."),
        expect=frozenset(
            {"auth.results.conflicting", "auth.spf.softfail", "auth.dmarc.fail", "auth.dkim.none"}
        ),
    )


def route_anomalies() -> Sample:
    headers = [
        "Return-Path: <x@cheap-mailer.example>",
        f"Received: from smtp.cheap-mailer.example (smtp.cheap-mailer.example [203.0.113.150])\n"
        f"\tby {MX} (Postfix) with ESMTP id Ra03\n\tfor <{RCPT}>; Tue, 02 Jun 2026 11:00:00 +0000",
        f"Authentication-Results: {MX}; spf=neutral smtp.mailfrom=cheap-mailer.example; "
        "dkim=none; dmarc=none header.from=cheap-mailer.example",
        "Received: from hop2.cheap-mailer.example ([203.0.113.151])\n"
        "\tby smtp.cheap-mailer.example with ESMTP id Ra02; Tue, 02 Jun 2026 08:30:00 +0000",
        "Received: from client ([192.168.7.20])\n"
        "\tby hop2.cheap-mailer.example with ESMTP id Ra01; Tue, 02 Jun 2026 09:00:00 +0000",
        'From: "accounts@yourbank.example" <x@cheap-mailer.example>',
        f"To: {RCPT}",
        "Subject: Statement available",
        "Date: Fri, 05 Jun 2026 09:00:00 +0000",
        "Message-ID: <r1@cheap-mailer.example>",
        *_PLAIN,
    ]
    return Sample(
        "route_anomalies",
        "Timestamps run backwards, one hop waits hours, the Date is in the future, and the "
        "display name shows a different address.",
        _eml(headers, "Your statement is ready."),
        expect=frozenset(
            {
                "received.time_backwards",
                "received.long_delay",
                "header.date.future",
                "header.display_name.embedded_address",
                "auth.spf.neutral",
                "auth.dmarc.none",
            }
        ),
    )


def minimal_headers() -> Sample:
    headers = ["To: reader@recipient.example", "Subject: hi", *_PLAIN]
    return Sample(
        "minimal_headers",
        "No From, Date, Message-ID, Received or Authentication-Results headers.",
        _eml(headers, "hello"),
        expect=frozenset(
            {
                "header.from.missing",
                "header.date.missing",
                "received.missing",
                "auth.results.missing",
            }
        ),
    )


def hostile_subject() -> Sample:
    """The subject decodes to a terminal escape sequence and a right-to-left override."""
    evil = "Invoice \x1b[2J\x1b[31mPAID‮txt.exe"
    encoded = base64.b64encode(evil.encode("utf-8")).decode("ascii")
    when = "Sun, 07 Jun 2026 10:00:00 +0000"
    hops = _final_hops("mail.northwind-books.example", "198.51.100.20", "Hs01", when)
    headers = [
        hops[0],
        f"Authentication-Results: {MX}; spf=pass smtp.mailfrom=northwind-books.example; "
        "dkim=pass header.d=northwind-books.example; "
        "dmarc=pass header.from=northwind-books.example",
        hops[1],
        "From: Accounts <accounts@northwind-books.example>",
        f"To: {RCPT}",
        f"Subject: =?utf-8?b?{encoded}?=",
        "Date: Sun, 07 Jun 2026 09:59:58 +0000",
        "Message-ID: <h1@northwind-books.example>",
        *_PLAIN,
    ]
    return Sample(
        "hostile_subject",
        "Subject hides a terminal escape sequence and a bidi override; output must escape them.",
        _eml(headers, "See attached."),
        expect=frozenset({"auth.dmarc.pass"}),
    )


def all_samples() -> list[Sample]:
    return [
        legit_newsletter(),
        display_name_spoof(),
        bec_reply_to(),
        auth_fail(),
        forged_auth_results(),
        route_anomalies(),
        minimal_headers(),
        hostile_subject(),
    ]


def write_samples(directory: Path = SAMPLES_DIR) -> list[Path]:
    directory.mkdir(parents=True, exist_ok=True)
    written = []
    for sample in all_samples():
        path = directory / f"{sample.name}.eml"
        path.write_bytes(sample.raw)
        written.append(path)
    return written


if __name__ == "__main__":
    for p in write_samples():
        print(p)
