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


class SignalGroup:
    """Collects repeated findings into one signal per id, with a capped list of examples."""

    def __init__(self, cap: int) -> None:
        self.cap = cap
        self.items: dict[str, tuple[str, list[dict[str, Any]], int]] = {}

    def add(self, signal_id: str, message: str, example: dict[str, Any]) -> None:
        msg, examples, count = self.items.get(signal_id, (message, [], 0))
        if len(examples) < self.cap and example not in examples:
            examples.append(example)
        self.items[signal_id] = (msg, examples, count + 1)

    def signals(self) -> list[Signal]:
        return [
            Signal(sid, msg, {"count": count, "examples": examples})
            for sid, (msg, examples, count) in self.items.items()
        ]
