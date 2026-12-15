# Changelog

## 0.1.1

Fixes from a review and from testing in a real browser.

- **Web UI uploads failed in real browsers.** Pages used `Referrer-Policy: no-referrer`, which
  makes browsers send `Origin: null` with the form, and the cross-site check refused it. The
  policy is now `same-origin` (still nothing is sent to other sites).
- **Crafted headers could blow up the report.** Repeated `Authentication-Results`, `To`, `Cc` and
  `Reply-To` headers, or huge `Received` headers, could turn a 16–55 MB email into a 200–330 MB
  report. Address lists are now capped at 100 (with the real count kept), only the first 20
  `Authentication-Results` headers are listed, long values are clipped, and a final check
  shortens values if a report would still exceed 32 MiB.
- **Slow analysis on huge host names.** Names longer than DNS allows are no longer IDNA-encoded
  or compared for lookalikes; domain lookups are cached. A crafted email that took 17–26 s now
  takes 1–6 s.
- **Web UI memory.** Reports are kept compressed, within a 256 MiB budget as well as the
  50-report limit.
- **PDF report:** long From/Reply-To lists and non-Latin text could make a table row taller than
  a page and crash the PDF; cells are now limited after escaping, and tall rows can split.
- **Display:** MIME content types are escaped like other values (a right-to-left override could
  disguise them); repeated Reply-To findings are grouped into one signal.
- **Errors:** an unexpected internal error now exits with code 2 instead of 1 ("suspicious");
  malformed or oversized worker results are reported as such; `enabled` in a rule file must be
  `true` or `false`.
- **Crashes found by fuzzing** (about 185,000 mutated emails): an invalid charset name, a NUL
  byte in a charset, a corrupt ZIP member offset, corrupt compressed data in an Office file,
  deeply nested address comments, and a bug in Python's own header parser could each stop the
  analysis with no verdict. All are handled, and the inputs are kept as regression tests.
- **Check isolation:** if one check (headers, authentication, server path, attachments, content)
  fails unexpectedly, the others still give a verdict; the failure is a finding (rule PARSE-002).
  Running out of memory is still reported as such.
- **Lookalike domains** are still detected when the host name is padded past DNS length limits.
- **Truncation is visible:** reports say when address lists, DKIM results or
  Authentication-Results headers were cut; shortened values are never exported as IOCs.
- **Web UI look:** layout for narrow screens, readable button in dark mode, a clearer 404 page,
  and an icon.
- `scripts/fuzz.py`: the mutation fuzzer used for these checks.

## 0.1.0

First release. Everything runs offline.

- **Intake and parsing:** size-limited reading, SHA-256, read-only evidence copies, bounded MIME
  parsing (M1).
- **Headers:** sender identity checks, SPF/DKIM/DMARC from `Authentication-Results` with
  forged-header detection, `Received` timeline and earliest external IP (M1).
- **Links and domains:** link extraction and unwrapping (Safe Links, Proofpoint, Google), IP and
  obfuscated hosts, shorteners, text/destination mismatch, lookalike and homoglyph domains
  against known brands and your organisation's domains; HTML and language checks (M2).
- **Attachments:** real file types, risky types and name tricks, Office macros and remote
  templates, PDF actions, archives with bomb protection, HTML smuggling, QR codes (M3).
- **Verdict:** 104 readable YAML rules, points plus decisive rules, tunable thresholds, user rule
  folders; IOC export to CSV or JSON; exit codes 0/1/3 and 2 for errors (M4).
- **Reports and web UI:** self-contained HTML and PDF reports; a local web UI without
  JavaScript; every analysis in a worker process with time and memory caps (M5).
