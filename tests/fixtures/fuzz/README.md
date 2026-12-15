# Fuzzing regressions

Each file made Albireo 0.1.0 crash during analysis. They were found by mutating the synthetic
samples in `tests/corpus/samples/` (random byte changes, truncation, duplication), so they
contain nothing from real email. `tests/test_fuzz_regressions.py` checks that every one is now
analysed completely.
