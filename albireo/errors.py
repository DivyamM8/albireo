"""Errors Albireo reports to the user."""


class AlbireoError(Exception):
    """Base class: the message is safe to show to the user."""


class InputError(AlbireoError):
    """The input file cannot be read or is not a regular file."""


class InputTooLarge(InputError):
    """The input file is larger than the configured limit."""


class EvidenceError(AlbireoError):
    """The evidence store is inconsistent (for example, a copy does not match its hash)."""


class ConfigError(AlbireoError):
    """The configuration file is missing (when named explicitly) or invalid."""


class RuleError(AlbireoError):
    """A rule file or the scoring thresholds are invalid."""


class AnalysisTimeout(AlbireoError):
    """The analysis ran past its time limit and was stopped."""


class AnalysisFailed(AlbireoError):
    """The analysis process ran out of memory or stopped unexpectedly."""


class ReportTooLarge(AlbireoError):
    """The report cannot be brought under the size limit."""
