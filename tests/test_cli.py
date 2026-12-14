import json

from albireo.cli import main
from tests.corpus.generate import SAMPLES_DIR


def test_json_output(tmp_path, capsys):
    assert main(["analyze", str(SAMPLES_DIR / "auth_fail.eml"), "--json", "--no-store"]) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["tool"] == "albireo"
    assert report["evidence"]["stored_path"] is None
    assert report["authentication"]["dmarc"]["result"] == "fail"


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
