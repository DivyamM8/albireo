# Changelog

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
