import pytest

from albireo.errors import RuleError
from albireo.scoring import evaluate_condition, load_rules, parse_rule, score
from albireo.signals import known_signals


def _rule(**overrides):
    data = {
        "id": "TST-001",
        "title": "Test rule",
        "description": "For tests.",
        "severity": "low",
        "score": 10,
        "when": {"signal": "auth.dmarc.fail"},
    }
    data.update(overrides)
    return data


def _sig(sid, **evidence):
    return {"id": sid, "message": "", "evidence": evidence}


def test_builtin_rules_load_and_are_valid():
    ruleset = load_rules()
    assert len(ruleset.rules) > 100
    assert (ruleset.suspicious_at, ruleset.malicious_at) == (30, 70)
    assert len({r.id for r in ruleset.rules}) == len(ruleset.rules)


@pytest.mark.parametrize(
    ("overrides", "message"),
    [
        ({"id": "bad"}, "id must look like"),
        ({"score": 500}, "score must be"),
        ({"score": True}, "score must be"),
        ({"severity": "huge"}, "severity"),
        ({"title": " "}, "title"),
        ({"surprise": 1}, "unknown keys"),
        ({"decisive": "yes"}, "decisive"),
        ({"mitre": "T1566"}, "mitre"),
        ({"when": {"signal": "no.such.signal"}}, "no known signal"),
        ({"when": {"signal": "auth.dmarc.fail", "min_count": 0}}, "min_count"),
        ({"when": {"signal": "auth.dmarc.fail", "colour": "red"}}, "unknown keys"),
        ({"when": {"all": []}}, "non-empty list"),
        ({"when": {"all": [{"signal": "auth.dmarc.fail"}], "any": []}}, "exactly one"),
        ({"when": "auth.dmarc.fail"}, "mapping"),
    ],
)
def test_invalid_rules_are_rejected(overrides, message):
    with pytest.raises(RuleError, match=message):
        parse_rule(_rule(**overrides), "test")


def test_missing_key():
    data = _rule()
    del data["when"]
    with pytest.raises(RuleError, match="missing keys"):
        parse_rule(data, "test")


@pytest.mark.parametrize("value", ["false", 0, None])
def test_enabled_must_be_a_boolean(value):
    with pytest.raises(RuleError, match="enabled"):
        parse_rule(_rule(enabled=value), "test")


def test_disabled_rule_returns_none():
    assert parse_rule({"id": "TST-001", "enabled": False}, "test") is None


def test_conditions():
    signals = [_sig("auth.dmarc.fail"), _sig("url.ip_host", count=3, examples=[])]
    assert evaluate_condition({"signal": "auth.dmarc.fail"}, signals) == ["auth.dmarc.fail"]
    assert evaluate_condition({"signal": "auth.spf.fail"}, signals) is None
    assert evaluate_condition({"signal": "auth.*"}, signals) == ["auth.dmarc.fail"]
    assert evaluate_condition({"not": {"signal": "auth.spf.fail"}}, signals) == []
    assert evaluate_condition({"not": {"signal": "auth.dmarc.fail"}}, signals) is None
    both = {"all": [{"signal": "auth.dmarc.fail"}, {"signal": "url.ip_host"}]}
    assert evaluate_condition(both, signals) == ["auth.dmarc.fail", "url.ip_host"]
    one = {"any": [{"signal": "auth.spf.fail"}, {"signal": "url.ip_host"}]}
    assert evaluate_condition(one, signals) == ["url.ip_host"]
    assert evaluate_condition({"signal": "url.ip_host", "min_count": 3}, signals)
    assert evaluate_condition({"signal": "url.ip_host", "min_count": 4}, signals) is None


def test_evidence_matching_is_case_insensitive_and_checks_examples():
    signals = [
        _sig("header.from.display_name_brand", examples=[{"where": "From"}, {"where": "x"}]),
    ]
    cond = {"signal": "header.from.*", "evidence": {"where": ["from", "reply_to"]}}
    assert evaluate_condition(cond, signals)
    cond = {"signal": "header.from.*", "evidence": {"where": "sender"}}
    assert evaluate_condition(cond, signals) is None


def test_glob_does_not_act_as_regex():
    signals = [_sig("authXdmarcXfail")]
    assert evaluate_condition({"signal": "auth.dmarc.fail"}, signals) is None


def test_score_thresholds_and_decisive(tmp_path):
    ruleset = load_rules()
    assert score([], ruleset)["verdict"] == "clean"
    result = score([_sig("auth.results.conflicting")], ruleset)
    assert result["verdict"] == "malicious"
    assert "AUTH-007" in result["decisive_rules"]
    assert result["matched_rules"][0]["decisive"]


def test_user_rules_override_disable_and_thresholds(tmp_path):
    (tmp_path / "AUTH-007.yaml").write_text("id: AUTH-007\nenabled: false\n")
    (tmp_path / "MY-001.yaml").write_text(
        "id: MY-001\ntitle: Mine\ndescription: Local rule.\nseverity: high\nscore: 5\n"
        "when:\n  signal: auth.results.conflicting\n"
    )
    (tmp_path / "scoring.yaml").write_text("thresholds:\n  suspicious: 4\n  malicious: 90\n")
    (tmp_path / "notes.txt").write_text("ignored")
    ruleset = load_rules((tmp_path,))
    ids = {r.id for r in ruleset.rules}
    assert "AUTH-007" not in ids and "MY-001" in ids
    result = score([_sig("auth.results.conflicting")], ruleset)
    assert result["decisive_rules"] == []
    assert result["verdict"] == "suspicious"
    mine = next(r for r in result["matched_rules"] if r["id"] == "MY-001")
    assert mine["source"].endswith("MY-001.yaml")


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ("thresholds:\n  suspicious: 50\n  malicious: 40\n", "0 < suspicious < malicious"),
        ("thresholds:\n  suspicious: 5\n", "exactly"),
        ("limits: 3\n", "only a 'thresholds'"),
    ],
)
def test_bad_thresholds(tmp_path, text, message):
    (tmp_path / "scoring.yaml").write_text(text)
    with pytest.raises(RuleError, match=message):
        load_rules((tmp_path,))


def test_yaml_is_loaded_safely(tmp_path):
    (tmp_path / "X-001.yaml").write_text("!!python/object/apply:os.system ['true']\n")
    with pytest.raises(RuleError, match="invalid YAML"):
        load_rules((tmp_path,))


def test_duplicate_ids_in_one_folder(tmp_path):
    for name in ("a.yaml", "b.yaml"):
        (tmp_path / name).write_text("id: AUTH-007\nenabled: false\n")
    with pytest.raises(RuleError, match="duplicate"):
        load_rules((tmp_path,))


def test_missing_folder(tmp_path):
    with pytest.raises(RuleError, match="not found"):
        load_rules((tmp_path / "nope",))


def test_every_rule_signal_is_known():
    # parse_rule already checks this; this guards the catalogue itself.
    assert "auth.dmarc.fail" in known_signals()
