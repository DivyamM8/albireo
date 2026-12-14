import json

import pytest

from albireo.cli import main
from tests.corpus.generate import SAMPLES_DIR


def test_json_output(tmp_path, capsys):
    assert main(["analyze", str(SAMPLES_DIR / "auth_fail.eml"), "--json", "--no-store"]) == 0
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
    assert "\x1b" not in out and "‮" not in out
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
