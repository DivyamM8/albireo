import json
import sys

import pytest

from albireo import cli, sandbox
from albireo.cli import main
from tests.corpus.generate import SAMPLES_DIR


def test_json_output(tmp_path, capsys):
    assert main(["analyze", str(SAMPLES_DIR / "auth_fail.eml"), "--json", "--no-store"]) == 3
    report = json.loads(capsys.readouterr().out)
    assert report["tool"] == "albireo"
    assert report["evidence"]["stored_path"] is None
    assert report["authentication"]["dmarc"]["result"] == "fail"
    assert report["defanged"] is True
    assert report["message"]["from"][0]["address"] == "service[@]paypal[.]com"
    assert report["route"]["origin_ip"] == "203[.]0[.]113[.]99"
    # Albireo's own fields stay intact.
    assert "auth.dmarc.fail" in {s["id"] for s in report["signals"]}
    assert report["evidence"]["source_name"] == "auth_fail.eml"


def test_json_raw(capsys):
    main(["analyze", str(SAMPLES_DIR / "auth_fail.eml"), "--json", "--raw", "--no-store"])
    report = json.loads(capsys.readouterr().out)
    assert report["defanged"] is False
    assert report["message"]["from"][0]["address"] == "service@paypal.com"
    assert report["route"]["origin_ip"] == "203.0.113.99"


def test_raw_needs_json(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["analyze", str(SAMPLES_DIR / "auth_fail.eml"), "--raw", "--no-store"])
    assert exc.value.code == 2


def test_text_output_is_escaped_and_defanged(capsys):
    assert main(["analyze", str(SAMPLES_DIR / "hostile_subject.eml"), "--no-store"]) == 0
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\u202e" not in out
    assert "\\u001b[2J" in out and "\\u202e" in out
    assert "northwind-books[.]example" in out
    assert "northwind-books.example" not in out


def test_json_output_has_no_raw_control_characters(capsys):
    main(["analyze", str(SAMPLES_DIR / "hostile_subject.eml"), "--json", "--no-store"])
    out = capsys.readouterr().out
    assert out.isascii() and "\x1b" not in out


def test_stores_evidence(tmp_path, capsys):
    evidence = tmp_path / "ev"
    assert (
        main(
            [
                "analyze",
                str(SAMPLES_DIR / "legit_newsletter.eml"),
                "--evidence-dir",
                str(evidence),
                "--json",
            ]
        )
        == 0
    )
    report = json.loads(capsys.readouterr().out)
    assert (evidence / f"{report['evidence']['sha256']}.eml").exists()


def test_missing_file_exit_code(capsys):
    assert main(["analyze", "/nonexistent/x.eml", "--no-store"]) == 2
    assert "file not found" in capsys.readouterr().err


def test_org_domain_from_cli_and_config(tmp_path, capsys):
    config = tmp_path / "c.toml"
    config.write_text('[organisation]\ndomains = ["other.example"]\n')
    sample = str(SAMPLES_DIR / "own_org_lookalike.eml")
    args = ["analyze", sample, "--json", "--raw", "--no-store", "--config", str(config)]
    main([*args, "--org-domain", "northwind-books.example"])
    report = json.loads(capsys.readouterr().out)
    assert report["settings"]["org_domains"] == ["other.example", "northwind-books.example"]
    assert "domain.lookalike_own" in {s["id"] for s in report["signals"]}

    main(args)  # without the CLI domain, the lookalike of northwind-books is not known
    report = json.loads(capsys.readouterr().out)
    assert "domain.lookalike_own" not in {s["id"] for s in report["signals"]}


def test_bad_org_domain_exit_code(capsys):
    sample = str(SAMPLES_DIR / "auth_fail.eml")
    assert main(["analyze", sample, "--no-store", "--org-domain", "not a domain"]) == 2
    assert "not a valid domain" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("sample", "code"),
    [("legit_newsletter", 0), ("bec_reply_to", 1), ("forged_auth_results", 3)],
)
def test_exit_code_follows_verdict(sample, code, capsys):
    assert main(["analyze", str(SAMPLES_DIR / f"{sample}.eml"), "--no-store"]) == code
    out = capsys.readouterr().out
    assert out.startswith("Albireo ") and "VERDICT: " in out


def test_text_report_shows_why(capsys):
    main(["analyze", str(SAMPLES_DIR / "forged_auth_results.eml"), "--no-store"])
    out = capsys.readouterr().out
    assert "VERDICT: MALICIOUS" in out and "Decisive: " in out and "AUTH-007" in out


def test_iocs_csv_and_json(tmp_path, capsys):
    csv_path, json_path = tmp_path / "i.csv", tmp_path / "i.json"
    sample = str(SAMPLES_DIR / "auth_fail.eml")
    main(["analyze", sample, "--no-store", "--iocs", str(csv_path)])
    assert '"ip","203[.]0[.]113[.]99"' in csv_path.read_text()
    main(["analyze", sample, "--no-store", "--iocs", str(json_path), "--raw"])
    doc = json.loads(json_path.read_text())
    assert doc["defanged"] is False
    assert any(i["type"] == "ip" and i["value"] == "203.0.113.99" for i in doc["iocs"])


def test_iocs_needs_known_suffix(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["analyze", str(SAMPLES_DIR / "auth_fail.eml"), "--iocs", str(tmp_path / "x.txt")])
    assert exc.value.code == 2


def test_rules_dir_changes_the_verdict(tmp_path, capsys):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "scoring.yaml").write_text("thresholds:\n  suspicious: 1000\n  malicious: 2000\n")
    sample = str(SAMPLES_DIR / "bec_reply_to.eml")
    assert main(["analyze", sample, "--no-store", "--rules-dir", str(rules)]) == 0


def test_bad_rules_dir_is_an_error(tmp_path, capsys):
    (tmp_path / "X-001.yaml").write_text("id: nope\n")
    sample = str(SAMPLES_DIR / "bec_reply_to.eml")
    assert main(["analyze", sample, "--no-store", "--rules-dir", str(tmp_path)]) == 2
    assert "albireo: error:" in capsys.readouterr().err


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "suspicious at 30" in out and "AUTH-007" in out and "decisive" in out


def test_config_rules_directory(tmp_path, capsys):
    rules = tmp_path / "myrules"
    rules.mkdir()
    (rules / "AUTH-007.yaml").write_text("id: AUTH-007\nenabled: false\n")
    config = tmp_path / "config.toml"
    config.write_text('[rules]\ndirectory = "myrules"\n')
    assert main(["rules", "--config", str(config)]) == 0
    assert "AUTH-007" not in capsys.readouterr().out


def test_html_and_pdf_reports(tmp_path, capsys):
    html, pdf = tmp_path / "r.html", tmp_path / "r.pdf"
    sample = str(SAMPLES_DIR / "auth_fail.eml")
    assert main(["analyze", sample, "--no-store", "--html", str(html), "--pdf", str(pdf)]) == 3
    assert "Content-Security-Policy" in html.read_text() and "MALICIOUS" in html.read_text()
    assert pdf.read_bytes().startswith(b"%PDF-")


def test_unwritable_output_is_an_error(tmp_path, capsys):
    sample = str(SAMPLES_DIR / "auth_fail.eml")
    target = tmp_path / "missing-dir" / "r.pdf"
    assert main(["analyze", sample, "--no-store", "--pdf", str(target)]) == 2
    assert "cannot write" in capsys.readouterr().err


def test_analysis_limits_reach_the_sandbox(monkeypatch, capsys):
    seen = {}
    real = sandbox.run_analysis

    def spy(data, evidence, options, limits):
        seen["limits"] = limits
        return real(data, evidence, options, limits)

    monkeypatch.setattr(cli, "run_analysis", spy)
    sample = str(SAMPLES_DIR / "auth_fail.eml")
    args = ["analyze", sample, "--no-store", "--max-memory-mb", "700", "--timeout", "9"]
    assert main(args) == 3
    assert seen["limits"] == sandbox.SandboxLimits(timeout_seconds=9, memory_mb=700)


def test_sandbox_failure_is_an_error(monkeypatch, capsys):
    monkeypatch.setattr(
        sandbox, "_command", lambda: [sys.executable, "-I", "-c", "import sys; sys.exit(9)"]
    )
    assert main(["analyze", str(SAMPLES_DIR / "auth_fail.eml"), "--no-store"]) == 2
    assert "stopped unexpectedly" in capsys.readouterr().err


@pytest.mark.parametrize("port", ["80", "70000", "x"])
def test_web_port_is_checked(port, capsys):
    with pytest.raises(SystemExit) as exc:
        main(["web", "--port", port])
    assert exc.value.code == 2


def test_unexpected_crash_is_an_error_not_a_verdict(monkeypatch, capsys):
    def boom(report):
        raise ValueError("bug")

    monkeypatch.setattr(cli, "render", boom)
    assert main(["analyze", str(SAMPLES_DIR / "auth_fail.eml"), "--no-store"]) == 2
    assert "internal error (ValueError)" in capsys.readouterr().err
