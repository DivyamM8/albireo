"""Every signal id a check can emit. Rule files are validated against this list, so a
typo in a rule is an error instead of a rule that silently never matches."""

from __future__ import annotations

import fnmatch
from functools import cache

from albireo.core.attachments import CATEGORY_MESSAGES, PDF_MESSAGES
from albireo.core.auth import KNOWN_RESULTS
from albireo.core.content import LINK_SIGNALS, phrase_categories

_STATIC = """
header.from.missing header.from.duplicate header.from.multiple header.from.unparseable
header.from.freemail header.reply_to.domain_mismatch header.reply_to.freemail
header.return_path.domain_mismatch header.display_name.brand_mismatch
header.display_name.embedded_address header.message_id.missing
header.message_id.domain_mismatch header.date.missing header.date.unparseable
header.date.future
auth.results.missing auth.results.untrusted_only auth.results.conflicting
auth.spf.absent auth.spf.unaligned auth.dkim.absent auth.dkim.unaligned auth.dmarc.absent
received.missing received.timestamp_unparseable received.time_backwards received.long_delay
received.timestamp_future
domain.lookalike domain.lookalike_own domain.brand_in_name domain.mixed_script
domain.known_brand_sender
html.form html.form_password html.tracking_pixel html.hidden_text html.script
html.embedded_content html.meta_refresh html.base_href
attachment.double_extension attachment.bidi_filename attachment.type_mismatch
attachment.eicar_test_file attachment.parse_error attachment.qr_code
attachment.html_smuggling attachment.html_obfuscated_script attachment.svg_active
attachment.html_credential_form attachment.archive_encrypted attachment.archive_bomb
attachment.archive_unlisted attachment.archive_nested_too_deep
attachment.office.macros attachment.office.xlm_macros attachment.office.autoexec
attachment.office.event_macros attachment.office.suspicious_macro
attachment.office.encrypted attachment.office.remote_template
attachment.pdf.obfuscated_names
parser.limit_reached analysis.check_failed
"""


@cache
def known_signals() -> frozenset[str]:
    ids = set(_STATIC.split())
    results = KNOWN_RESULTS | {"other"}
    ids |= {f"auth.{method}.{r}" for method in ("spf", "dkim", "dmarc") for r in results}
    ids |= {f"url.{flag}" for flag in LINK_SIGNALS}
    ids |= {f"attachment.{category}" for category in CATEGORY_MESSAGES}
    ids |= {f"attachment.pdf.{flag}" for flag in PDF_MESSAGES}
    ids |= {f"language.{c.name}" for c in phrase_categories()}
    return frozenset(ids)


def matching_signals(pattern: str) -> list[str]:
    """Known ids matching an exact id or a wildcard pattern such as ``attachment.pdf.*``."""
    return sorted(i for i in known_signals() if fnmatch.fnmatchcase(i, pattern))
