"""Shared result types."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class Signal:
    """One fact a check observed about the email.

    Signals carry no severity: the rule files (milestone M4) decide how much each
    one counts. ``message`` is fixed text; values taken from the email go in
    ``evidence`` so they can be defanged and escaped before display.
    """

    id: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "message": self.message, "evidence": self.evidence}
