import json
import os
import re
import sys

import pytest

from albireo import sandbox
from albireo.analysis import AnalysisOptions
from albireo.limits import Limits
from albireo.web import ReportStore, WebSettings, create_app
from tests.corpus.generate import SAMPLES_DIR

SAMPLE = SAMPLES_DIR / "display_name_spoof.eml"


def _app(tmp_path, **kwargs):
    settings = WebSettings(
        options=kwargs.pop("options", AnalysisOptions()),
        evidence_dir=kwargs.pop("evidence_dir", tmp_path / "evidence"),
        **kwargs,
    )
    app = create_app(settings)
    app.testing = True
    return app


def _token(client):
    page = client.get("/").get_data(as_text=True)
    return re.search(r'name="csrf_token" value="([0-9a-f]+)"', page).group(1)


def _upload(client, token, path=SAMPLE, **extra):
    with open(path, "rb") as fh:
        data = {"csrf_token": token, "eml": (fh, path.name), **extra}
        return client.post("/analyze", data=data, content_type="multipart/form-data")


@pytest.fixture
def client(tmp_path):
    return _app(tmp_path).test_client()


def test_index_sets_session_and_security_headers(client):
    response = client.get("/")
    assert response.status_code == 200
    cookie = response.headers["Set-Cookie"]
    assert "albireo_session=" in cookie and "HttpOnly" in cookie and "SameSite=Strict" in cookie
    csp = response.headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp and "script" not in csp
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Cache-Control"] == "no-store"
    assert "<script" not in response.get_data(as_text=True)


def test_upload_report_and_downloads(tmp_path):
    client = _app(tmp_path).test_client()
    response = _upload(client, _token(client))
    assert response.status_code == 303
    report_url = response.headers["Location"]
    page = client.get(report_url).get_data(as_text=True)
    assert "MALICIOUS" in page or "SUSPICIOUS" in page
    assert "display_name_spoof.eml" in page
    assert list((tmp_path / "evidence").glob("*.eml"))  # kept, like the CLI

    pdf = client.get(report_url + "/report.pdf")
    assert pdf.data.startswith(b"%PDF-") and pdf.mimetype == "application/pdf"
    assert "attachment;" in pdf.headers["Content-Disposition"]
    html = client.get(report_url + "/report.html")
    assert html.headers["Content-Security-Policy"] == "sandbox; default-src 'none'"
    defanged = json.loads(client.get(report_url + "/report.json").data)
    raw = json.loads(client.get(report_url + "/report.json?raw=1").data)
    assert defanged["defanged"] is True and raw["defanged"] is False
    assert "[@]" in defanged["message"]["from"][0]["address"]
    assert "@" in raw["message"]["from"][0]["address"]
    assert client.get(report_url + "/iocs.csv").data.startswith(b'"type","value","context"')
    assert json.loads(client.get(report_url + "/iocs.json").data)["defanged"] is True
    assert client.get(report_url + "/nope.txt").status_code == 404
    # Listed on the upload page for this session.
    assert report_url in client.get("/").get_data(as_text=True)


def test_no_store_checkbox(tmp_path):
    client = _app(tmp_path).test_client()
    assert _upload(client, _token(client), no_store="1").status_code == 303
    assert not (tmp_path / "evidence").exists()


def test_server_without_evidence(tmp_path):
    client = _app(tmp_path, evidence_dir=None).test_client()
    assert "turned off" in client.get("/").get_data(as_text=True)
    assert _upload(client, _token(client)).status_code == 303


def test_reports_are_private_to_their_session(tmp_path):
    app = _app(tmp_path)
    alice, mallory = app.test_client(), app.test_client()
    url = _upload(alice, _token(alice)).headers["Location"]
    assert alice.get(url).status_code == 200
    _token(mallory)  # has a session of its own
    assert mallory.get(url).status_code == 404
    assert mallory.get(url + "/report.json").status_code == 404


def test_404_wording(tmp_path):
    client = _app(tmp_path).test_client()
    _token(client)
    missing_report = client.get("/r/" + "x" * 32).get_data(as_text=True)
    assert "kept only in memory" in missing_report
    url = _upload(client, _token(client)).headers["Location"]
    wrong_kind = client.get(url + "/report.docx")
    assert wrong_kind.status_code == 404
    assert "kept only in memory" not in wrong_kind.get_data(as_text=True)


def test_csrf_token_required(client):
    _token(client)
    assert _upload(client, "0" * 64).status_code == 400
    assert _upload(client, "").status_code == 400


def test_upload_without_session_is_refused(tmp_path):
    client = _app(tmp_path).test_client()
    token = _token(client)
    client.delete_cookie("albireo_session")
    assert _upload(client, token).status_code == 400


@pytest.mark.parametrize(
    "headers",
    [{"Origin": "http://evil.example"}, {"Sec-Fetch-Site": "cross-site"}],
)
def test_cross_site_posts_are_refused(client, headers):
    token = _token(client)
    with open(SAMPLE, "rb") as fh:
        response = client.post(
            "/analyze",
            data={"csrf_token": token, "eml": (fh, "x.eml")},
            headers=headers,
            content_type="multipart/form-data",
        )
    assert response.status_code == 400


def test_browser_style_upload_is_accepted(tmp_path):
    # What Chrome sends for the form on Albireo's own page.
    client = _app(tmp_path).test_client()
    page = client.get("/", headers={"Host": "127.0.0.1:8765"}).get_data(as_text=True)
    token = re.search(r'name="csrf_token" value="([0-9a-f]+)"', page).group(1)
    origin = "http://127.0.0.1:8765"
    with open(SAMPLE, "rb") as fh:
        response = client.post(
            "/analyze",
            data={"csrf_token": token, "eml": (fh, "x.eml")},
            headers={"Host": "127.0.0.1:8765", "Origin": origin, "Sec-Fetch-Site": "same-origin"},
            content_type="multipart/form-data",
        )
    assert response.status_code == 303


def test_referrer_policy_keeps_the_origin_header(client):
    # "no-referrer" makes browsers send "Origin: null", which would block every upload.
    assert client.get("/").headers["Referrer-Policy"] == "same-origin"
    assert 'content="same-origin"' in client.get("/").get_data(as_text=True)


@pytest.mark.parametrize("host", ["evil.example", "evil.example:8765", "127.0.0.2:8765"])
def test_dns_rebinding_is_blocked(client, host):
    assert client.get("/", headers={"Host": host}).status_code == 400


@pytest.mark.parametrize("host", ["127.0.0.1:8765", "localhost:8765", "[::1]:8765"])
def test_loopback_hosts_are_accepted(client, host):
    assert client.get("/", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize("limit", [1000, 150_000])  # refused by Werkzeug / by Albireo
def test_too_large(tmp_path, limit):
    app = _app(tmp_path, options=AnalysisOptions(limits=Limits(max_file_bytes=limit)))
    client = app.test_client()
    big = SAMPLES_DIR / "office_macros.eml"  # about 199 KB
    response = _upload(client, _token(client), path=big)
    assert response.status_code == 413
    assert "File too large" in response.get_data(as_text=True)


def test_empty_and_missing_file(client):
    token = _token(client)
    assert client.post("/analyze", data={"csrf_token": token}).status_code == 400


def test_slot_is_released_after_each_analysis(tmp_path):
    client = _app(tmp_path, max_concurrent=1).test_client()
    token = _token(client)
    assert _upload(client, token).status_code == 303
    assert _upload(client, token).status_code == 303


def test_busy(tmp_path):
    client = _app(tmp_path, max_concurrent=0).test_client()
    response = _upload(client, _token(client))
    assert response.status_code == 503 and "Busy" in response.get_data(as_text=True)


def test_analysis_timeout_is_shown(tmp_path, monkeypatch):
    monkeypatch.setattr(
        sandbox, "_command", lambda: [sys.executable, "-I", "-c", "import time; time.sleep(30)"]
    )
    client = _app(tmp_path, sandbox=sandbox.SandboxLimits(timeout_seconds=1)).test_client()
    response = _upload(client, _token(client))
    assert response.status_code == 422
    assert "longer than 1 seconds" in response.get_data(as_text=True)
    # The server keeps working afterwards.
    assert client.get("/").status_code == 200


def test_upload_name_is_reduced_to_a_base_name(tmp_path):
    client = _app(tmp_path).test_client()
    with open(SAMPLE, "rb") as fh:
        response = client.post(
            "/analyze",
            data={"csrf_token": _token(client), "eml": (fh, "..\\..\\dir/<img src=x>.eml")},
            content_type="multipart/form-data",
        )
    page = client.get(response.headers["Location"]).get_data(as_text=True)
    assert "&lt;img src=x&gt;.eml" in page and "<img" not in page and "dir" not in page


def _fake_report(name, padding=0):
    return {
        "evidence": {"source_name": name},
        "verdict": {"verdict": "clean"},
        "pad": os.urandom(padding // 2).hex(),  # compresses to about half
    }


def test_store_round_trip_and_owner_check():
    store = ReportStore(capacity=5, max_bytes=10_000_000)
    rid = store.add("alice", _fake_report("a.eml"))
    assert store.get("alice", rid)["evidence"]["source_name"] == "a.eml"
    assert store.get("mallory", rid) is None
    assert store.get("alice", "missing") is None
    assert [item.name for _, item in store.recent("alice")] == ["a.eml"]
    assert store.recent("mallory") == []


def test_store_count_limit():
    store = ReportStore(capacity=3, max_bytes=10_000_000)
    ids = [store.add("s", _fake_report(f"{i}.eml")) for i in range(5)]
    assert store.size[0] == 3
    assert store.get("s", ids[0]) is None and store.get("s", ids[1]) is None
    assert store.get("s", ids[4]) is not None


def test_store_byte_budget_evicts_oldest_but_keeps_newest():
    store = ReportStore(capacity=50, max_bytes=300_000)
    ids = [store.add("s", _fake_report(f"{i}.eml", padding=400_000)) for i in range(4)]
    count, held = store.size
    assert count == 1 and store.get("s", ids[-1]) is not None  # each is about 200 KB compressed
    small = store.add("s", _fake_report("small.eml"))
    count, held = store.size
    assert held <= 300_000 and store.get("s", small) is not None


def test_store_names_are_made_safe():
    store = ReportStore(capacity=5)
    store.add("s", _fake_report("evil\u202egpj.exe"))
    assert store.recent("s")[0][1].name == "evil\\u202egpj.exe"
