<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo/logo-dark.svg">
    <img src="docs/logo/logo-light.svg" alt="Albireo" height="100">
  </picture>
</h1>

A local, explainable phishing email analyser. Give it a suspicious `.eml` file and it tells you what it
found, why it matters, and the evidence behind each finding. Everything runs on your machine.

> **Why "Albireo"?** To the naked eye Albireo looks like a single star; through a telescope it splits
> into a gold star and a blue one. A phishing email works the same way: it looks like one sender until
> you inspect it.

**Status:** v0.1.0, the first release. Treat the verdict as an aid to a human analyst, not as a
filter.

## Screenshots

All screenshots show `tests/corpus/samples/homoglyph_sender.eml`, a synthetic test email whose
sender domain spells "apple" with a Cyrillic letter.

**Web UI: upload** (`albireo web`)

![Upload page of the Albireo web UI](docs/screenshots/web-upload.png)

**Web UI: report.** The verdict comes first, with every rule that matched and its points. Links,
addresses and IPs are defanged.

![Albireo report page with a malicious verdict and the rules that matched](docs/screenshots/web-report.png)

**PDF report** (`--pdf report.pdf`, or the PDF download in the web UI)

<img src="docs/screenshots/pdf-report.png" alt="First page of the Albireo PDF report" width="560">

## What it does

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
- **Verdict:** clean, suspicious or malicious, with the score and the rules that matched shown at
  the top of the report ("Why"). See [Rules and scoring](#rules-and-scoring).
- **IOC export:** sender addresses and domains, link URLs and hosts, the origin IP and file
  names and hashes, as CSV or JSON.
- **Reports:** text in the terminal, full JSON, a self-contained HTML file and a PDF. Every
  value from the email is escaped and defanged in all of them (JSON keeps originals only with
  `--raw`).
- **Web UI:** a local page to upload an email, read the report and download it in every
  format. It has no JavaScript and listens only on 127.0.0.1.

Each check emits **signals**: facts with evidence. Readable rule files turn signals into points and
a verdict; nothing is hidden.

## Quick start

```bash
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r requirements.lock
.venv/bin/pip install --no-deps -e .

.venv/bin/albireo analyze tests/corpus/samples/display_name_spoof.eml
.venv/bin/albireo analyze suspicious.eml --json
.venv/bin/albireo analyze suspicious.eml --pdf report.pdf --html report.html --iocs iocs.csv
.venv/bin/albireo web          # then open http://127.0.0.1:8765/
```

Options:

| Option | Meaning |
|---|---|
| `--json` | Print the full report as JSON, defanged (`evil[.]com`) and ASCII-only, so no control characters reach the terminal. |
| `--raw` | With `--json` or `--iocs`: keep the original values, for tools that need them (`"defanged": false` in the output). |
| `--iocs FILE` | Also write the indicators to `FILE.csv` or `FILE.json`, defanged unless `--raw`. |
| `--html FILE` | Also write a self-contained HTML report (no script, nothing loaded from anywhere). |
| `--pdf FILE` | Also write a PDF report. |
| `--rules-dir DIR` | Extra rule folder (repeatable); see below. |
| `--no-store` | Don't keep an evidence copy. |
| `--evidence-dir DIR` | Where evidence copies go. Default: `$ALBIREO_DATA_DIR/evidence`, else `~/.local/share/albireo/evidence`. |
| `--trusted-authserv-id ID` | Your receiving server's `Authentication-Results` identifier (repeatable). Without it, the topmost block is trusted. |
| `--org-domain DOMAIN` | One of your organisation's domains, checked for lookalikes (repeatable). Added to the config file's list. |
| `--config PATH` | Config file. Default: `$ALBIREO_CONFIG`, else `~/.config/albireo/config.toml`. |
| `--max-size-mb N` | Largest file accepted (default 25). |
| `--timeout SECONDS` | Stop an analysis that runs longer (default 60). |
| `--max-memory-mb MB` | Memory cap for the analysis process (default 2048). |

Exit codes of `albireo analyze`: **0** clean, **1** suspicious, **3** malicious, **2** error. So a
script can act on the verdict:

```bash
albireo analyze mail.eml --json > report.json; status=$?
```

`albireo rules` lists the rules in use (with any extra folders), and fails if one is invalid.

### Config file

```toml
# ~/.config/albireo/config.toml
[organisation]
domains = ["northwind-books.example"]

[authentication]
trusted_authserv_ids = ["mx.northwind-books.example"]

[rules]
directory = "~/albireo-rules"   # extra rules; a relative path starts at the config file
```

Command-line options add to these lists. Unknown sections or keys are errors, so a typo cannot be
silently ignored.

## Web UI

```bash
albireo web [--port 8765] [--no-store] [--org-domain ...] [--rules-dir ...] [--config ...]
```

It takes the same analysis options as `analyze` (config file, organisation domains, rules,
limits). Open `http://127.0.0.1:8765/`, choose an `.eml` file and press Analyse. The report page
offers the PDF, HTML, JSON and IOC downloads; the raw (not defanged) JSON and IOC files are
labelled as such.

It is meant for one person on their own computer:

- it listens on 127.0.0.1 only, and answers only requests addressed to `127.0.0.1`,
  `localhost` or `[::1]` (this stops DNS-rebinding attacks from web pages);
- pages contain no JavaScript, and the Content-Security-Policy allows none;
- uploads need a token tied to a `SameSite=Strict` cookie, so other sites cannot submit files;
- a report can be opened only from the browser session that created it; reports live in memory
  and are gone when the server stops (evidence copies stay on disk, as with the CLI, unless you
  tick "Don't keep an evidence copy" or start the server with `--no-store`);
- at most two analyses run at a time, each in the sandbox described below.

## Rules and scoring

The built-in rules are in [albireo/rules/](albireo/rules/), one YAML file per rule:

```yaml
id: AUTH-007
title: Forged authentication results
description: >-
  A lower Authentication-Results header claims a pass the receiving server did not record.
severity: critical        # info | low | medium | high | critical
score: 50                 # points; negative points are reassuring
decisive: true            # optional: malicious whatever the total score
mitre: [T1656]            # optional
when:                     # signal / all / any / not
  signal: auth.results.conflicting
```

A condition can also match evidence (`evidence: {where: [from, reply_to]}`), require a number of
occurrences (`min_count: 3`) or use a wildcard (`signal: "attachment.archive.*"`). Every signal a
rule names must exist, so a typo is an error rather than a rule that never fires.

The total of the matched rules is compared with the thresholds in `scoring.yaml` (suspicious from
30, malicious from 70). A decisive rule (for example forged authentication results, a known
EICAR test file or a file name that hides its real extension) makes the verdict malicious on its own.

To tune the rules, make a folder and pass it with `--rules-dir` or `[rules] directory`:

- a file with the same `id` as a built-in rule replaces it;
- `id: AUTH-011` plus `enabled: false` turns a rule off;
- a `scoring.yaml` with `thresholds:` changes the thresholds;
- new ids add rules.

Rule files are read with a safe YAML loader, limited to 64 KiB each and 1000 per folder.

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
- control characters and bidi overrides are shown as escapes (`\u202e`), and hosts, addresses and
  IPs are defanged (`evil[.]com`) in the text report and in JSON unless you pass `--raw`;
- every analysis runs in a separate worker process (`python -I -m albireo.worker`) with a
  wall-clock limit, a CPU-time limit, a memory cap and an output cap (`--timeout`,
  `--max-memory-mb`). If a crafted file makes a parser hang or explode, only the worker is
  stopped. The worker's result comes back as JSON, so a compromised worker cannot run code in
  the main process;
- each check (headers, authentication, server path, attachments, content) is isolated: if one
  fails on malformed input, the others still produce a verdict, and the failure is reported as
  a finding (rule PARSE-002), because mail that breaks parsers is an evasion technique;
- reports have a size ceiling (32 MiB as JSON): address lists, repeated headers and long values
  are capped, so a crafted email cannot make the report explode;
- the parsers are fuzzed with mutated emails (`scripts/fuzz.py`); inputs that once crashed are
  kept as regression tests in `tests/fixtures/fuzz/`;
- the HTML report and the web pages carry no script and a strict Content-Security-Policy; the
  PDF report escapes ReportLab markup, so text from the email cannot add images or links, and
  shows characters outside Latin-1 as `\uXXXX` (which makes lookalike letters visible);
- there is no network access. Opt-in online lookups may come in a later release.

See [SECURITY.md](SECURITY.md) for the threat model and how to report a vulnerability.

## Development

```bash
.venv/bin/pip install --require-hashes -r requirements-dev.lock && .venv/bin/pip install --no-deps -e .
.venv/bin/pytest
.venv/bin/ruff check . && .venv/bin/ruff format --check .
.venv/bin/bandit -q -c pyproject.toml -r albireo
.venv/bin/pip-audit --strict -r requirements.lock -r requirements-dev.lock
.venv/bin/python -I scripts/fuzz.py tests/corpus/samples /tmp/albireo-fuzz 600   # 10 minutes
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
| **M4** ✅ | YAML rules, scoring, verdict, IOC export |
| **M5** ✅ | Web UI, HTML/PDF report, hardening, v0.1.0 |
| Later | Opt-in online lookups (reputation services, DKIM re-check over DNS), more languages, RAR/7z contents |

## Third-party test files

`tests/fixtures/oletools/` holds benign Office files from the oletools test suite (BSD
license, see the README in that folder). Their macros were read before they were added.

## License

Apache-2.0. See [LICENSE](LICENSE).
