import json
import re
import sys

import pytest

from albireo import sandbox
from albireo.analysis import AnalysisOptions
from albireo.limits import Limits
from albireo.web import WebSettings, create_app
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
