import hashlib
import os
import stat

import pytest

from albireo.core.intake import read_input, store_evidence, take_in
from albireo.errors import EvidenceError, InputError, InputTooLarge


def test_take_in_hashes_and_stores_read_only(tmp_path):
    src = tmp_path / "mail.eml"
    src.write_bytes(b"Subject: x\r\n\r\nbody")
    data, ev = take_in(src, max_bytes=1000, evidence_dir=tmp_path / "evidence")
    assert ev.sha256 == hashlib.sha256(data).hexdigest()
    stored = tmp_path / "evidence" / f"{ev.sha256}.eml"
    assert ev.stored_path == str(stored)
    assert stored.read_bytes() == data
    assert stat.S_IMODE(stored.stat().st_mode) == 0o444
    assert stat.S_IMODE((tmp_path / "evidence").stat().st_mode) == 0o700


def test_storing_twice_is_a_no_op(tmp_path):
    data = b"same"
    digest = hashlib.sha256(data).hexdigest()
    first = store_evidence(data, digest, tmp_path)
    assert store_evidence(data, digest, tmp_path) == first
    assert [p.name for p in tmp_path.iterdir()] == [first.name]  # no temp files left


def test_tampered_copy_is_detected(tmp_path):
    digest = hashlib.sha256(b"original").hexdigest()
    path = store_evidence(b"original", digest, tmp_path)
    os.chmod(path, 0o644)
    path.write_bytes(b"changed")
    with pytest.raises(EvidenceError):
        store_evidence(b"original", digest, tmp_path)


def test_no_store(tmp_path):
    src = tmp_path / "m.eml"
    src.write_bytes(b"x")
    _, ev = take_in(src, max_bytes=10, evidence_dir=None)
    assert ev.stored_path is None


def test_too_large(tmp_path):
    src = tmp_path / "big.eml"
    src.write_bytes(b"x" * 11)
    with pytest.raises(InputTooLarge):
        read_input(src, 10)


@pytest.mark.parametrize("make", ["missing", "directory", "fifo"])
def test_refuses_non_regular_files(tmp_path, make):
    target = tmp_path / "t"
    if make == "directory":
        target.mkdir()
    elif make == "fifo":
        os.mkfifo(target)
    with pytest.raises(InputError):
        read_input(target, 10)
