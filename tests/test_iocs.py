import csv
import io
import json

from albireo.iocs import _cell, defang_iocs, extract_iocs, to_csv, to_json
from albireo.text import defang_report


def _report(**overrides):
    report = {
        "evidence": {"sha256": "ab" * 32},
        "verdict": {"verdict": "malicious", "score": 99},
        "message": {
            "from": [{"address": "ceo@evil-pay.example", "domain": "evil-pay.example"}],
            "reply_to": [{"address": "boss@gmail.com", "domain": "gmail.com"}],
            "to": [{"address": "victim@corp.example", "domain": "corp.example"}],
            "return_path": None,
        },
        "route": {"origin_ip": "203.0.113.9"},
        "links": [
            {
                "scheme": "https",
                "final_url": "https://login.evil-pay.example/x",
                "host": "login.evil-pay.example",
                "org_domain": "evil-pay.example",
                "source": "html",
                "flags": [],
            },
            {
                "scheme": "https",
                "final_url": "https://www.paypal.com/help",
                "host": "www.paypal.com",
                "org_domain": "paypal.com",
                "source": "html",
                "flags": [],
            },
            {
                "scheme": "https",
                "final_url": "https://corp.example/intranet",
                "host": "corp.example",
                "org_domain": "corp.example",
                "source": "text",
                "flags": [],
            },
            {
                "scheme": "http",
                "final_url": "http://198.51.100.7/a",
                "host": "198.51.100.7",
                "org_domain": None,
                "source": "text",
                "flags": ["ip_host"],
            },
            {"scheme": "mailto", "final_url": "mailto:a@b.example", "source": "html"},
        ],
        "attachments": [
            {
                "name": "inv.zip",
                "detected_type": "zip",
                "sha256": "cd" * 32,
                "members": [{"name": "inv.exe", "detected_type": "pe", "sha256": "ef" * 32}],
            }
        ],
    }
    report.update(overrides)
    return report


def _pairs(iocs):
    return {(i["type"], i["value"]) for i in iocs}


def test_extracts_and_excludes():
    pairs = _pairs(extract_iocs(_report(), ("corp.example",)))
    assert ("email", "ceo@evil-pay.example") in pairs
    assert ("domain", "evil-pay.example") in pairs
    assert ("email", "boss@gmail.com") in pairs  # the address is an indicator...
    assert ("domain", "gmail.com") not in pairs  # ...the free-mail domain is not
    assert ("url", "https://login.evil-pay.example/x") in pairs
    assert ("ip", "203.0.113.9") in pairs
    assert ("ip", "198.51.100.7") in pairs
    assert ("sha256", "ef" * 32) in pairs and ("filename", "inv.exe") in pairs
    values = {v for _, v in pairs}
    assert not any("paypal.com" in v for v in values)  # real brand domain
    assert not any("corp.example" in v for v in values)  # own organisation, recipients
    assert not any(v.startswith("mailto:") for v in values)


def test_internal_origin_ip_is_left_out():
    assert ("ip", "10.1.2.3") not in _pairs(extract_iocs(_report(route={"origin_ip": "10.1.2.3"})))


def test_defanging():
    iocs = defang_iocs(extract_iocs(_report()))
    pairs = _pairs(iocs)
    assert ("url", "hxxps://login[.]evil-pay[.]example/x") in pairs
    assert ("ip", "203[.]0[.]113[.]9") in pairs
    assert ("email", "ceo[@]evil-pay[.]example") in pairs
    assert ("sha256", "cd" * 32) in pairs


def test_report_defang_handles_ip_iocs():
    report = {"iocs": [{"type": "ip", "value": "203.0.113.9", "context": "x"}]}
    assert defang_report(report)["iocs"][0]["value"] == "203[.]0[.]113[.]9"


def test_csv_guards_formulas():
    assert _cell("=HYPERLINK(1)") == "'=HYPERLINK(1)"
    assert _cell("+1") == "'+1" and _cell("@x") == "'@x" and _cell("\tx") == "'\tx"
    assert _cell("ok") == "ok"
    text = to_csv([{"type": "filename", "value": "=cmd|' /c calc'!A0", "context": "a"}])
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[0] == ["type", "value", "context"]
    assert rows[1][1].startswith("'=")


def test_json_document():
    doc = json.loads(to_json([], _report(), defanged=True))
    assert doc["email_sha256"] == "ab" * 32
    assert doc["verdict"] == "malicious" and doc["defanged"] is True
