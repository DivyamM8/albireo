from datetime import UTC, datetime

import pytest

from albireo.analysis import AnalysisOptions

# A fixed clock: every corpus sample was "received" in early June 2026.
FIXED_NOW = datetime(2026, 6, 10, 12, 0, tzinfo=UTC)


@pytest.fixture
def options() -> AnalysisOptions:
    return AnalysisOptions(now=FIXED_NOW)
