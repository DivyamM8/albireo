"""Rules and verdict: readable YAML rules turn signals into a score and a verdict.

A rule matches signals (by id, optionally by evidence) and adds its points. A *decisive*
rule makes the verdict "malicious" on its own. Otherwise the total score is compared
with the thresholds in ``scoring.yaml``.

Rule file (one per file, ``<ID>.yaml``)::

    id: AUTH-008
    title: DMARC fails for a known brand's domain
    description: Why the rule exists, in plain words.
    severity: critical          # info | low | medium | high | critical (for display)
    score: 60                   # points added when the rule matches (negative = reassuring)
    decisive: true              # optional: forces "malicious"
    mitre: [T1566.002]          # optional ATT&CK techniques
    when:                       # a condition:
      all:                      #   all / any: lists of conditions; not: one condition
        - signal: auth.dmarc.fail
        - signal: domain.known_brand_sender
          evidence: {where: [from, reply_to]}   # optional: match evidence values
          min_count: 1                          # optional: how many occurrences at least
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from pathlib import Path
from typing import Any

import yaml

from albireo.errors import RuleError
from albireo.signals import matching_signals

SEVERITIES = ("info", "low", "medium", "high", "critical")
VERDICTS = ("clean", "suspicious", "malicious")
MAX_RULE_BYTES = 64 * 1024
MAX_RULES = 1000
_ID = re.compile(r"^[A-Z]{2,8}-\d{3}$")
_RULE_KEYS = {"id", "title", "description", "severity", "score", "decisive", "when"}
_OPTIONAL_KEYS = {"mitre", "references", "enabled"}
_SIGNAL_KEYS = {"signal", "evidence", "min_count"}


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    description: str
    severity: str
    score: int
    decisive: bool
    when: dict[str, Any]
    mitre: tuple[str, ...] = ()
    source: str = "built-in"


@dataclass(frozen=True, slots=True)
class RuleSet:
    rules: tuple[Rule, ...]
    suspicious_at: int
    malicious_at: int


# --- Loading and validation -------------------------------------------------------------


def _check_condition(cond: Any, where: str) -> None:
    if not isinstance(cond, dict) or len(cond) == 0:
        raise RuleError(f"{where}: a condition must be a mapping")
    keys = set(cond)
    if "signal" in keys:
        if unknown := keys - _SIGNAL_KEYS:
            raise RuleError(f"{where}: unknown keys {sorted(unknown)} in a signal condition")
        pattern = cond["signal"]
        if not isinstance(pattern, str) or not matching_signals(pattern):
            raise RuleError(f"{where}: no known signal matches {pattern!r}")
        evidence = cond.get("evidence", {})
        if not isinstance(evidence, dict) or not all(
            isinstance(k, str) and isinstance(v, (str, int, bool, list))
            for k, v in evidence.items()
        ):
            raise RuleError(f"{where}: evidence must map names to values or lists of values")
        min_count = cond.get("min_count", 1)
        if not isinstance(min_count, int) or isinstance(min_count, bool) or min_count < 1:
            raise RuleError(f"{where}: min_count must be a positive whole number")
        return
    if len(keys) != 1 or not keys <= {"all", "any", "not"}:
        raise RuleError(f"{where}: use exactly one of signal / all / any / not, got {sorted(keys)}")
    (op, value) = next(iter(cond.items()))
    if op == "not":
        _check_condition(value, f"{where}.not")
    else:
        if not isinstance(value, list) or not value:
            raise RuleError(f"{where}.{op}: must be a non-empty list")
        for i, sub in enumerate(value):
            _check_condition(sub, f"{where}.{op}[{i}]")


def parse_rule(data: Any, source: str) -> Rule | None:
    """Validate one rule document. Returns None for ``enabled: false``."""
    if not isinstance(data, dict):
        raise RuleError(f"{source}: a rule file must be a mapping")
    if not isinstance(data.get("enabled", True), bool):
        raise RuleError(f"{source}: enabled must be true or false")
    if data.get("enabled", True) is False:
        if not isinstance(data.get("id"), str):
            raise RuleError(f"{source}: a disabled rule still needs its id")
        return None
    if missing := _RULE_KEYS - set(data) - {"decisive"}:
        raise RuleError(f"{source}: missing keys {sorted(missing)}")
    if unknown := set(data) - _RULE_KEYS - _OPTIONAL_KEYS:
        raise RuleError(f"{source}: unknown keys {sorted(unknown)}")
    rule_id = data["id"]
    if not isinstance(rule_id, str) or not _ID.match(rule_id):
        raise RuleError(f"{source}: id must look like ABC-001, got {rule_id!r}")
    for key in ("title", "description"):
        if not isinstance(data[key], str) or not data[key].strip():
            raise RuleError(f"{source}: {key} must be non-empty text")
    if data["severity"] not in SEVERITIES:
        raise RuleError(f"{source}: severity must be one of {', '.join(SEVERITIES)}")
    score = data["score"]
    if not isinstance(score, int) or isinstance(score, bool) or not -100 <= score <= 100:
        raise RuleError(f"{source}: score must be a whole number from -100 to 100")
    decisive = data.get("decisive", False)
    if not isinstance(decisive, bool):
        raise RuleError(f"{source}: decisive must be true or false")
    mitre = data.get("mitre", [])
    if not isinstance(mitre, list) or not all(isinstance(m, str) for m in mitre):
        raise RuleError(f"{source}: mitre must be a list of technique ids")
    _check_condition(data["when"], f"{source}: when")
    return Rule(
        rule_id,
        data["title"].strip(),
        " ".join(data["description"].split()),
        data["severity"],
        score,
        decisive,
        data["when"],
        tuple(mitre),
        source,
    )


def _load_yaml(path: Path | Any, label: str) -> Any:
    text = path.read_bytes()
    if len(text) > MAX_RULE_BYTES:
        raise RuleError(f"{label}: larger than {MAX_RULE_BYTES} bytes")
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise RuleError(f"{label}: invalid YAML ({exc.__class__.__name__})") from None


def _thresholds(data: Any, label: str) -> tuple[int, int]:
    if not isinstance(data, dict) or set(data) != {"thresholds"}:
        raise RuleError(f"{label}: expected only a 'thresholds' mapping")
    t = data["thresholds"]
    if not isinstance(t, dict) or set(t) != {"suspicious", "malicious"}:
        raise RuleError(f"{label}: thresholds needs exactly 'suspicious' and 'malicious'")
    s, m = t["suspicious"], t["malicious"]
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in (s, m)) or not 0 < s < m:
        raise RuleError(
            f"{label}: thresholds must be whole numbers with 0 < suspicious < malicious"
        )
    return s, m


def _read_dir(entries: list[Any], label: str) -> tuple[dict[str, Rule | None], Any]:
    rules: dict[str, Rule | None] = {}
    scoring = None
    yaml_files = sorted(
        (e for e in entries if e.name.endswith((".yaml", ".yml")) and e.is_file()),
        key=lambda e: e.name,
    )
    if len(yaml_files) > MAX_RULES:
        raise RuleError(f"{label}: more than {MAX_RULES} rule files")
    for entry in yaml_files:
        where = f"{label}/{entry.name}"
        data = _load_yaml(entry, where)
        if entry.name in {"scoring.yaml", "scoring.yml"}:
            scoring = _thresholds(data, where)
            continue
        rule = parse_rule(data, where)
        rule_id = rule.id if rule else data["id"]
        if rule_id in rules:
            raise RuleError(f"{where}: duplicate rule id {rule_id}")
        rules[rule_id] = rule
    return rules, scoring


@cache
def _builtin() -> tuple[dict[str, Rule | None], tuple[int, int]]:
    rules, scoring = _read_dir(list(files("albireo.rules").iterdir()), "built-in rules")
    if scoring is None:
        raise RuleError("built-in rules: scoring.yaml is missing")
    return rules, scoring


def load_rules(extra_dirs: tuple[Path, ...] = ()) -> RuleSet:
    """Built-in rules, then each extra folder: same id replaces, ``enabled: false`` removes."""
    builtin, scoring = _builtin()
    merged = dict(builtin)
    for directory in extra_dirs:
        if not directory.is_dir():
            raise RuleError(f"rules folder not found: {directory}")
        rules, extra_scoring = _read_dir(list(directory.iterdir()), str(directory))
        merged.update(rules)
        scoring = extra_scoring or scoring
    active = tuple(sorted((r for r in merged.values() if r), key=lambda r: r.id))
    return RuleSet(active, scoring[0], scoring[1])


# --- Evaluation -------------------------------------------------------------------------


def _evidence_items(signal: dict[str, Any]) -> list[dict[str, Any]]:
    evidence = signal.get("evidence") or {}
    return evidence.get("examples") or [evidence]


def _value_matches(actual: Any, wanted: Any) -> bool:
    options = wanted if isinstance(wanted, list) else [wanted]
    values = actual if isinstance(actual, list) else [actual]
    return any(str(v).casefold() == str(o).casefold() for v in values for o in options)


def _match_signal(cond: dict[str, Any], signals: list[dict[str, Any]]) -> list[str] | None:
    pattern = cond["signal"]
    wanted = cond.get("evidence", {})
    hits: list[str] = []
    count = 0
    for signal in signals:
        if not re.fullmatch(_glob_to_regex(pattern), signal["id"]):
            continue
        items = _evidence_items(signal)
        if wanted:
            items = [
                i for i in items if all(_value_matches(i.get(k), v) for k, v in wanted.items())
            ]
            count += len(items)
        else:
            count += signal.get("evidence", {}).get("count", 1) or 1
        if items and signal["id"] not in hits:
            hits.append(signal["id"])
    if count >= cond.get("min_count", 1) and hits:
        return hits
    return None


@cache
def _glob_to_regex(pattern: str) -> str:
    return ".*".join(re.escape(part) for part in pattern.split("*"))


def evaluate_condition(cond: dict[str, Any], signals: list[dict[str, Any]]) -> list[str] | None:
    """Signal ids that satisfied the condition, or None when it does not match."""
    if "signal" in cond:
        return _match_signal(cond, signals)
    if "not" in cond:
        return None if evaluate_condition(cond["not"], signals) is not None else []
    results = [evaluate_condition(sub, signals) for sub in cond.get("all", cond.get("any", []))]
    if "all" in cond:
        if any(r is None for r in results):
            return None
        return sorted({s for r in results for s in r})  # type: ignore[union-attr]
    matched = [r for r in results if r is not None]
    return sorted({s for r in matched for s in r}) if matched else None


def score(signals: list[dict[str, Any]], ruleset: RuleSet) -> dict[str, Any]:
    matched = []
    for rule in ruleset.rules:
        reasons = evaluate_condition(rule.when, signals)
        if reasons is not None:
            matched.append((rule, reasons))
    total = sum(rule.score for rule, _ in matched)
    decisive = [rule.id for rule, _ in matched if rule.decisive]
    if decisive or total >= ruleset.malicious_at:
        verdict = "malicious"
    elif total >= ruleset.suspicious_at:
        verdict = "suspicious"
    else:
        verdict = "clean"
    matched.sort(key=lambda item: (not item[0].decisive, -item[0].score, item[0].id))
    return {
        "verdict": verdict,
        "score": total,
        "decisive_rules": decisive,
        "thresholds": {"suspicious": ruleset.suspicious_at, "malicious": ruleset.malicious_at},
        "rules_loaded": len(ruleset.rules),
        "matched_rules": [
            {
                "id": rule.id,
                "title": rule.title,
                "description": rule.description,
                "severity": rule.severity,
                "score": rule.score,
                "decisive": rule.decisive,
                "mitre": list(rule.mitre),
                "signals": reasons,
                "source": rule.source,
            }
            for rule, reasons in matched
        ],
    }
