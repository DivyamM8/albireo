import subprocess
import sys

import pytest

from albireo import sandbox
from albireo.analysis import AnalysisOptions, analyze_bytes
from albireo.core.intake import Evidence, sha256_hex
from albireo.errors import AnalysisFailed, AnalysisTimeout, InputError
from albireo.sandbox import SandboxLimits, run_analysis
from tests.corpus.generate import SAMPLES_DIR


def _sample(name="office_macros"):
    data = (SAMPLES_DIR / f"{name}.eml").read_bytes()
    return data, Evidence(sha256_hex(data), len(data), f"{name}.eml", "", None)


def _fake_worker(monkeypatch, code):
    monkeypatch.setattr(sandbox, "_command", lambda: [sys.executable, "-I", "-c", code])


def test_same_result_as_in_process(options):
    data, evidence = _sample()
    inside = analyze_bytes(data, evidence, options)
    outside = run_analysis(data, evidence, options)
    assert outside["signals"] == inside["signals"]
    assert outside["verdict"] == inside["verdict"]


def test_default_rules_are_loaded_in_the_worker():
    data, evidence = _sample()
    assert run_analysis(data, evidence, AnalysisOptions())["verdict"]["rules_loaded"] > 100


def test_timeout(monkeypatch):
    _fake_worker(monkeypatch, "import time; time.sleep(30)")
    with pytest.raises(AnalysisTimeout, match="longer than 1 seconds"):
        run_analysis(*_sample(), AnalysisOptions(), SandboxLimits(timeout_seconds=1))


@pytest.mark.skipif(sys.platform != "linux", reason="RLIMIT_AS is enforced on Linux")
def test_worker_caps_its_memory():
    code = (
        "from albireo.worker import _cap\n"
        "_cap(200, 10, 1 << 20)\n"
        "try:\n"
        "    b = bytearray(1 << 30)\n"
        "except MemoryError:\n"
        "    raise SystemExit(7)\n"
    )
    result = subprocess.run([sys.executable, "-I", "-c", code], check=False)  # noqa: S603
    assert result.returncode == 7


def test_out_of_memory_is_reported(monkeypatch):
    _fake_worker(monkeypatch, 'print(\'{"status": "memory", "body": null}\')')
    with pytest.raises(AnalysisFailed, match="more than 512 MiB"):
        run_analysis(*_sample(), AnalysisOptions(), SandboxLimits(memory_mb=512))


@pytest.mark.parametrize(
    "code",
    [
        "import sys; sys.exit(1)",
        "print('not json')",
        'print(\'{"status": "ok", "body": [1]}\')',
        "import os; os.abort()",
    ],
)
def test_broken_worker_is_an_error(monkeypatch, code):
    _fake_worker(monkeypatch, code)
    with pytest.raises(AnalysisFailed):
        run_analysis(*_sample(), AnalysisOptions())


def test_errors_keep_their_type(monkeypatch):
    _fake_worker(
        monkeypatch,
        'print(\'{"status": "error", "body": {"type": "InputError", "message": "bad"}}\')',
    )
    with pytest.raises(InputError, match="bad"):
        run_analysis(*_sample(), AnalysisOptions())


def test_crash_reports_only_the_kind(monkeypatch):
    _fake_worker(monkeypatch, 'print(\'{"status": "crash", "body": "KeyError"}\')')
    with pytest.raises(AnalysisFailed, match=r"internal error \(KeyError\)"):
        run_analysis(*_sample(), AnalysisOptions())


@pytest.mark.parametrize(
    "payload",
    [
        '{"status": "error", "body": "x"}',
        '{"status": "ok", "body": {"verdict": {}}}',
        '{"status": "crash", "body": "evil text with spaces"}',
        '{"status": "nonsense", "body": null}',
    ],
)
def test_malformed_results_are_failures(monkeypatch, payload):
    _fake_worker(monkeypatch, f"print({payload!r})")
    with pytest.raises(AnalysisFailed):
        run_analysis(*_sample(), AnalysisOptions())


def test_oversized_result_is_named(monkeypatch):
    monkeypatch.setattr(sandbox, "MAX_OUTPUT_BYTES", 1000)
    _fake_worker(monkeypatch, "print('x' * 5000)")
    with pytest.raises(AnalysisFailed, match="larger than"):
        run_analysis(*_sample(), AnalysisOptions())
