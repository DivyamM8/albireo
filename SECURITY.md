# Security

Albireo reads email that was written by an attacker. This page explains what it protects
against, what it does not, and how to report a problem.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub: open the repository's **Security** tab
and choose **Report a vulnerability**. Do not open a public issue. Include the Albireo version,
the command or page you used and, if you can, a sample file that shows the problem (zip it with
a password and give the password in the report).

## What Albireo protects against

| Threat | Protection |
|---|---|
| Hostile content running on the analyst's machine | Nothing is rendered, opened or run: HTML is parsed as text, attachments are read as bytes, macros are read by oletools and never executed, no remote content is loaded. |
| Parser bugs, endless loops and memory explosions | Limits on every structure (sizes, counts, depth, decompression ratio, image pixels). Each analysis runs in a separate worker process with time, CPU, memory and output caps; the worker returns JSON, never pickle. |
| Terminal and display tricks | Control, invisible and bidi characters are shown as `\uXXXX`; JSON output is ASCII only. |
| Accidental clicks on dangerous links | URLs, hosts, addresses and IPs are defanged (`hxxps://evil[.]com`) in every report unless `--raw` is asked for. No report contains a working link. |
| Script injection into reports | The HTML report and the web pages contain no JavaScript and carry a Content-Security-Policy that allows none. Values are escaped by Jinja; PDF text is escaped for ReportLab markup. |
| Spreadsheet formula injection | IOC CSV cells that start with `=`, `+`, `-`, `@`, tab or carriage return are prefixed with `'`. |
| Other web pages attacking the local web UI | Loopback-only listener, Host header check (DNS rebinding), CSRF token with a `SameSite=Strict` cookie, Origin and `Sec-Fetch-Site` checks, `frame-ancestors 'none'`, reports visible only to the session that created them. |
| Tampering with evidence | Evidence copies are written atomically, named by SHA-256 and made read-only (0444) in a 0700 folder; a stored copy is re-hashed before it is reused. |
| Supply chain | Hash-pinned lockfiles, `pip install --require-hashes`, GitHub Actions pinned by commit, `pip-audit` and Bandit in CI. |

## What it does not protect against

- **Other users of the same computer.** The web UI is for one person on their own machine. A
  local user who can read your browser cookies or your evidence folder can read your reports.
  Do not expose the web UI on a network; it only listens on 127.0.0.1 by design.
- **Bugs that escape a process.** The worker limits damage from parser bugs but is not an
  operating-system sandbox: it runs as your user and can read what you can read. For high-risk
  samples, run Albireo in a disposable virtual machine.
- **Wrong verdicts.** Scoring is rule-based and explainable, not proof. A clean verdict does not
  mean an email is safe; read the reasons.
- **Opening the evidence.** Stored `.eml` files are the original, live email. Do not open them in
  a mail client.

## Supported versions

Only the latest release receives security fixes.
