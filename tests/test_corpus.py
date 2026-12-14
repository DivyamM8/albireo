"""Every synthetic sample must produce its expected signals, and none of its forbidden ones."""

from dataclasses import replace

import pytest

from albireo.analysis import analyze_bytes
from albireo.core.intake import Evidence, sha256_hex
from albireo.signals import known_signals
from tests.corpus.generate import EXPECTED_VERDICTS, SAMPLES_DIR, Sample, all_samples

SAMPLES = all_samples()


def _analyze(sample: Sample, options):
    options = replace(options, org_domains=sample.org_domains)
    evidence = Evidence(sha256_hex(sample.raw), len(sample.raw), sample.name, "", None)
    return analyze_bytes(sample.raw, evidence, options)


def _committed(sample: Sample) -> Sample:
    return replace(sample, raw=(SAMPLES_DIR / f"{sample.name}.eml").read_bytes())


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s.name)
def test_expected_signals(sample: Sample, options):
    # The committed file is what users try, so that is what is checked.
    ids = {s["id"] for s in _analyze(_committed(sample), options)["signals"]}
    assert sample.expect <= ids, f"missing: {sorted(sample.expect - ids)}"
    assert not (sample.forbid & ids), f"unexpected: {sorted(sample.forbid & ids)}"


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s.name)
def test_committed_samples_match_generator(sample: Sample, options):
    committed = _committed(sample)
    if sample.deterministic:
        assert committed.raw == sample.raw, "run: python tests/corpus/generate.py"
    else:  # compressed content differs between zlib builds; compare what Albireo finds
        signals = [_analyze(s, options)["signals"] for s in (committed, sample)]
        assert [x["id"] for x in signals[0]] == [x["id"] for x in signals[1]]


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s.name)
def test_expected_verdict(sample: Sample, options):
    verdict = _analyze(_committed(sample), options)["verdict"]
    matched = [(r["id"], r["score"]) for r in verdict["matched_rules"]]
    assert verdict["verdict"] == EXPECTED_VERDICTS[sample.name], (verdict["score"], matched)


def test_every_sample_has_an_expected_verdict():
    assert {s.name for s in SAMPLES} == set(EXPECTED_VERDICTS)


@pytest.mark.parametrize("sample", SAMPLES, ids=lambda s: s.name)
def test_every_emitted_signal_is_in_the_catalogue(sample: Sample, options):
    # Rules are checked against the catalogue, so a signal missing from it cannot be scored.
    ids = {s["id"] for s in _analyze(_committed(sample), options)["signals"]}
    assert ids <= known_signals(), sorted(ids - known_signals())
