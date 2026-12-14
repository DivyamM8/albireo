"""Every synthetic sample must produce its expected signals, and none of its forbidden ones."""

from dataclasses import replace

import pytest

from albireo.analysis import analyze_bytes
from albireo.core.intake import Evidence, sha256_hex
from tests.corpus.generate import SAMPLES_DIR, Sample, all_samples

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
