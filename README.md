# Albireo

A local, explainable phishing email analyser. Give it a suspicious `.eml` file and it tells you what it
found, why it matters, and the evidence behind each finding. Everything runs on your machine.

> **Why "Albireo"?** To the naked eye Albireo looks like a single star; through a telescope it splits
> into a gold star and a blue one. A phishing email works the same way: it looks like one sender until
> you inspect it.

**Status:** early development (milestone M1 of 5). Not ready for production use.

## What works today (M1)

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
| `--max-size-mb N` | Largest file accepted (default 25). |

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
- limits apply to file size, header count and size, MIME parts and depth, and Received hops;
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
| M2 | Links, lookalike domains, HTML analysis |
| M3 | Attachments: types, macros, PDFs, archives, QR codes |
| M4 | YAML rules, scoring, verdict, IOC export |
| M5 | Web UI, HTML/PDF report, hardening, v0.1.0 |

## License

Apache-2.0. See [LICENSE](LICENSE).
