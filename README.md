# Albireo

A local, explainable phishing email analyser. Give it a suspicious `.eml` file and it tells you what it
found, why it matters, and the evidence behind each finding. Everything runs on your machine.

> **Why "Albireo"?** To the naked eye Albireo looks like a single star; through a telescope it splits
> into a gold star and a blue one. A phishing email works the same way: it looks like one sender until
> you inspect it.

**Status:** early development (milestone M3 of 5). Not ready for production use.

## What works today (M1–M3)

- **Intake:** reads the file within a size limit and refuses devices, pipes and folders. It computes
  the SHA-256 and stores a read-only evidence copy (`<sha256>.eml`, mode 0444).
- **Parsing:** the headers and a bounded list of MIME parts. Nothing is rendered or executed.
- **Sender identity:** From, Reply-To and Return-Path mismatches; brand names in the display name
  (`"PayPal Support" <x@gmail.com>`); addresses hidden in the display name; free-mail senders;
  Message-ID domain.
- **Authentication:** SPF, DKIM and DMARC results from `Authentication-Results`, with alignment to
  the From domain. A fake "all pass" header added by the sender is detected.
- **Server path:** `Received` headers as a timeline (oldest first), with delays, IPs, the earliest
  external IP, timestamps that run backwards, and future dates.
- **Links:** collected from the HTML and plain-text bodies. The checks cover visible text
  showing one domain while the link goes to another, raw and disguised IP addresses
  (`http://3405803926/`), shorteners, `user@host` tricks, and `data:`, `javascript:`, `smb:` and
  `file:` links, plus odd ports. Links rewritten by Microsoft Safe Links, Proofpoint (v1–v3) or
  Google redirects are unwrapped offline to show the real destination.
- **Lookalike domains:** typos (`paypall.com`), lookalike characters (`paypa1.com`, `rnicrosoft.com`,
  `apple.com` with a Cyrillic "а"), the same name on another TLD (`paypal.co`), brand names inside
  other domains (`paypal.com.account-review.example`), and labels that mix alphabets. Sender and
  link domains are compared with the built-in brand list and **your organisation's domains**.
- **HTML, parsed as text and never rendered:** forms (and password fields), tracking pixels (detected,
  never loaded), hidden text, scripts, frames, automatic redirects, `<base>` tricks.
- **Language:** English phrases about urgency, credentials and payments
  (`albireo/data/phrases.json`).
- **Attachments and inline images**, none of them opened or run:
  - the real file type from the content, compared with the extension; double extensions
    (`invoice.pdf.exe`) and right-to-left override tricks in file names;
  - risky types: programs, scripts, disk images, shortcuts, installers, OneNote, HTML/SVG;
  - Office: VBA macros (open/close triggers shown separately from click handlers), Excel 4
    macros, encrypted documents, remote templates (template injection);
  - PDF: JavaScript, automatic actions, launch actions, embedded files, form submission,
    hex-escaped keywords; links inside the PDF are checked like email links;
  - HTML smuggling, obfuscated script, SVG images with script, local phishing pages;
  - ZIP, gzip and tar: contents listed and checked recursively (up to 3 levels), password
    protection flagged, zip bombs caught before expansion;
  - QR codes in images and inside PDFs ("quishing"); the decoded links are checked;
  - SHA-256, SHA-1 and MD5 of every file.
- **Output:** a text report (every value escaped and defanged) or the full JSON report.

Each check emits **signals**: facts with evidence and no hidden scoring. In M4, the readable rule
files will turn signals into a verdict.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps -e .

.venv/bin/albireo analyze tests/corpus/samples/display_name_spoof.eml
.venv/bin/albireo analyze suspicious.eml --json
```

Options:

| Option | Meaning |
|---|---|
| `--json` | Print the full report as JSON, defanged (`evil[.]com`) and ASCII-only, so no control characters reach the terminal. |
| `--raw` | With `--json`: keep the original values, for tools that need them (`"defanged": false` in the output). |
| `--no-store` | Don't keep an evidence copy. |
| `--evidence-dir DIR` | Where evidence copies go. Default: `$ALBIREO_DATA_DIR/evidence`, else `~/.local/share/albireo/evidence`. |
| `--trusted-authserv-id ID` | Your receiving server's `Authentication-Results` identifier (repeatable). Without it, the topmost block is trusted. |
| `--org-domain DOMAIN` | One of your organisation's domains, checked for lookalikes (repeatable). Added to the config file's list. |
| `--config PATH` | Config file. Default: `$ALBIREO_CONFIG`, else `~/.config/albireo/config.toml`. |
| `--max-size-mb N` | Largest file accepted (default 25). |

### Config file

```toml
# ~/.config/albireo/config.toml
[organisation]
domains = ["northwind-books.example"]

[authentication]
trusted_authserv_ids = ["mx.northwind-books.example"]
```

Command-line options add to these lists. Unknown sections or keys are errors, so a typo cannot be
silently ignored.

## Which headers can be trusted?

Each server that handles an email adds headers **on top**. Only the headers your own mail system
added can be trusted. Everything below them was already in the message when it arrived, and the
sender may have written it. So Albireo:

- trusts only the topmost `Authentication-Results` block, or the ones from the IDs you pass with
  `--trusted-authserv-id`, and flags lower headers that claim a pass the trusted server did not record;
- labels the earliest external IP in the server path as "can be forged".

## Security baseline

The input is hostile, so:

- the tool never renders HTML, opens attachments or loads remote content;
- limits apply to file size, header count and size, MIME parts and depth, Received hops, body
  size, HTML elements, number of links, archive members, nesting depth, decompressed bytes,
  compression ratio, image size and number of QR scans;
- control characters and bidi overrides are shown as escapes (`‮`), and hosts, addresses and
  IPs are defanged (`evil[.]com`) in the text report and in JSON unless you pass `--raw`;
- there is no network access (optional online lookups are planned as opt-in).

## Development

```bash
.venv/bin/pip install --require-hashes -r requirements-dev.lock && .venv/bin/pip install --no-deps -e .
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/bandit -q -c pyproject.toml -r albireo
.venv/bin/pip-audit --strict -r requirements.lock -r requirements-dev.lock
```

The test corpus in `tests/corpus/samples/` is synthetic and built by `tests/corpus/generate.py`.
Domains are real brand names or `.example`, IPs come from documentation ranges, and no live
malware is included. Change the generator and rerun it; a test fails if the samples drift from it.

To update dependencies, edit `pyproject.toml` and regenerate the locks:

```bash
.venv/bin/pip-compile --generate-hashes --strip-extras -o requirements.lock pyproject.toml
.venv/bin/pip-compile --generate-hashes --strip-extras --allow-unsafe --extra dev -o requirements-dev.lock pyproject.toml
```

## Roadmap

| Stage | Scope |
|---|---|
| **M1** ✅ | Intake, parsing, headers, authentication, server path, CLI JSON |
| **M2** ✅ | Links, lookalike domains, HTML analysis, organisation config |
| **M3** ✅ | Attachments: types, macros, PDFs, archives, QR codes |
| M4 | YAML rules, scoring, verdict, IOC export |
| M5 | Web UI, HTML/PDF report, hardening, v0.1.0 |

## Third-party test files

`tests/fixtures/oletools/` holds benign Office files from the oletools test suite (BSD
license, see the README in that folder). Their macros were read before they were added.

## License

Apache-2.0. See [LICENSE](LICENSE).
