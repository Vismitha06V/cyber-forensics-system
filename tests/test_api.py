"""API, authentication and security tests.

Supabase is replaced by a small fake, so these run offline and never touch a real account.
The app is built on a small generated dataset, not the real evidence.
"""
import hashlib
import os
import tempfile

import pandas as pd
import pytest
from fastapi.testclient import TestClient

os.environ.setdefault("LOG_DIR", tempfile.mkdtemp())   # test runs never write into the project's logs folder

from backend.web import auth  # noqa: E402
from backend.web.app import create_app  # noqa: E402

LABELS = ["Normal Traffic", "DoS", "DDoS", "Port Scanning", "Brute Force"]
CATEGORY = {"Normal Traffic": "normal_traffic", "DoS": "dos", "DDoS": "ddos",
            "Port Scanning": "port_scan", "Brute Force": "brute_force"}
TAMPER_ROWS = [5, 1200, 2000]

USERS = {
    # email: (password, role, team)
    "viewer@example.test": ("viewer-pass-1", None, None),                 # no role set -> viewer, no team
    "analyst@example.test": ("analyst-pass-1", "investigator", "team-a"),
    "other@example.test": ("other-pass-1", "investigator", "team-b"),
    "teamviewer@example.test": ("teamviewer-pass-1", None, "team-a"),     # viewer on team-a
    "admin@example.test": ("admin-pass-1", "admin", None),
}
TOKENS: dict = {}   # token -> user payload, filled by the fake Supabase


def _payload(email: str, role, team=None):
    meta = {}
    if role:
        meta["role"] = role
    if team:
        meta["team"] = team
    return {"id": hashlib.sha256(email.encode()).hexdigest()[:8] + "-0000-4000-8000-" + hashlib.sha256(email.encode()).hexdigest()[8:20], "email": email, "app_metadata": meta}


def fake_sign_in(email, password):
    if email not in USERS or USERS[email][0] != password:
        return None
    token = f"tok-{email}"
    TOKENS[token] = _payload(email, USERS[email][1], USERS[email][2])
    return {"access_token": token, "expires_in": 3600, "user": TOKENS[token]}


def fake_fetch_user(token):
    payload = TOKENS.get(token)
    return auth.user_from_payload(payload) if payload else None


def fake_sign_out_remote(token):
    TOKENS.pop(token, None)


def fake_sign_up(email, password):
    if email in USERS:
        return {"status": 422, "body": {"msg": "User already registered"}}
    return {"status": 200, "body": {"id": "new"}}


@pytest.fixture
def data_dir(tmp_path):
    n = 2500
    df = pd.DataFrame({"source_row": range(n),
                       "label": [LABELS[i % len(LABELS)] for i in range(n)]})
    df["predicted_label"] = df["label"]
    df["category"] = df["label"].map(CATEGORY)
    df["severity"] = "low"
    df["is_anomaly"] = df.index % 10 == 0
    df["anomaly_score"] = -0.1
    df.to_csv(tmp_path / "analyzed_evidence.csv", index=False)

    tampered = df.copy()
    for r in TAMPER_ROWS:
        tampered.loc[r, "label"] = "Normal Traffic" if tampered.loc[r, "label"] != "Normal Traffic" else "DoS"
    tampered.to_csv(tmp_path / "tampered_evidence.csv", index=False)
    return tmp_path


@pytest.fixture
def client(data_dir, monkeypatch):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.test")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "test-publishable-key")
    monkeypatch.setattr(auth, "sign_in", fake_sign_in)
    monkeypatch.setattr(auth, "_fetch_user", fake_fetch_user)
    monkeypatch.setattr(auth, "sign_out_remote", fake_sign_out_remote)
    monkeypatch.setattr(auth, "sign_up", fake_sign_up)
    monkeypatch.setattr(auth, "_cache", {})
    TOKENS.clear()
    app = create_app(str(data_dir))
    return TestClient(app, raise_server_exceptions=False)


def login(client, email, password):
    return client.post("/auth/login", json={"email": email, "password": password})


# ---- Public pages and health ----

def test_health_is_public_and_reveals_no_rows(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "ok"
    assert "events" not in res.json()


def test_security_headers_are_sent(client):
    res = client.get("/health")
    assert res.headers["X-Frame-Options"] == "DENY"
    assert res.headers["X-Content-Type-Options"] == "nosniff"
    assert "default-src 'self'" in res.headers["Content-Security-Policy"]


def test_page_is_served(client):
    res = client.get("/")
    assert res.status_code == 200
    assert "Evidence Integrity" in res.text


# ---- Protected data ----

def test_timeline_requires_sign_in(client):
    assert client.get("/timeline").status_code == 401


def test_verify_requires_sign_in(client):
    assert client.get("/verify").status_code == 401


def test_timeline_returns_summary_for_signed_in_viewer(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    res = client.get("/timeline?limit=3")
    assert res.status_code == 200
    body = res.json()
    assert body["summary"]["total"] == 2500
    assert len(body["events"]) == 3


def test_timeline_limit_is_capped(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    assert client.get("/timeline?limit=100000").status_code == 422


def test_viewer_cannot_run_verification(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    assert client.get("/verify?copy=original").status_code == 403


def test_investigator_can_verify_original_and_tampered(client):
    login(client, "analyst@example.test", "analyst-pass-1")
    original = client.get("/verify?copy=original").json()
    assert original["altered_count"] == 0
    tampered = client.get("/verify?copy=tampered").json()
    assert tampered["altered_rows"] == TAMPER_ROWS


def test_verify_takes_no_file_path(client):
    login(client, "analyst@example.test", "analyst-pass-1")
    res = client.get("/verify?path=/etc/passwd")
    assert res.status_code == 200
    assert res.json()["altered_count"] == 0           # answered from the sealed original, never from the path


def test_unknown_copy_is_rejected(client):
    login(client, "analyst@example.test", "analyst-pass-1")
    assert client.get("/verify?copy=../../etc/passwd").status_code == 422


# ---- Sign-in, sessions and sign-out ----

def test_wrong_password_gets_a_generic_message(client):
    res = login(client, "viewer@example.test", "wrong")
    assert res.status_code == 401
    assert res.json()["detail"] == "Email or password is incorrect."


def test_unknown_email_gets_the_same_message(client):
    res = login(client, "nobody@example.test", "whatever")
    assert res.status_code == 401
    assert res.json()["detail"] == "Email or password is incorrect."


def test_login_sets_httponly_strict_cookie(client):
    res = login(client, "viewer@example.test", "viewer-pass-1")
    assert res.status_code == 200
    cookie = res.headers["set-cookie"].lower()
    assert "httponly" in cookie
    assert "samesite=strict" in cookie
    assert auth.COOKIE_NAME in cookie
    assert "access_token" not in res.text          # the token never appears in the response body


def test_me_reports_the_signed_in_account(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    res = client.get("/auth/me")
    assert res.json() == {"email": "viewer@example.test", "role": "viewer", "team": ""}


def test_logout_ends_the_session_everywhere(client):
    res = login(client, "analyst@example.test", "analyst-pass-1")
    old_token = res.cookies.get(auth.COOKIE_NAME)
    assert client.get("/timeline").status_code == 200
    client.post("/auth/logout")
    assert client.get("/timeline").status_code == 401
    # The old token must not work even if someone kept a copy of it
    client.cookies.set(auth.COOKIE_NAME, old_token)
    assert client.get("/timeline").status_code == 401


def test_sign_in_rate_limit_blocks_repeated_attempts(client):
    for _ in range(5):
        assert login(client, "viewer@example.test", "wrong").status_code == 401
    assert login(client, "viewer@example.test", "wrong").status_code == 429


def test_password_change_needs_a_session(client):
    res = client.put("/auth/password", json={"new_password": "a-new-password"})
    assert res.status_code == 401


def test_password_must_be_at_least_eight_characters(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    assert client.put("/auth/password", json={"new_password": "short"}).status_code == 422


def test_register_rejects_a_duplicate_email(client):
    res = client.post("/auth/register", json={"email": "viewer@example.test", "password": "long-enough-pass"})
    assert res.status_code == 409


def test_register_creates_an_account(client):
    res = client.post("/auth/register", json={"email": "new@example.test", "password": "long-enough-pass"})
    assert res.status_code == 200


def test_sign_in_is_refused_when_supabase_is_not_configured(monkeypatch):
    monkeypatch.delenv("SUPABASE_URL", raising=False)
    monkeypatch.delenv("SUPABASE_PUBLISHABLE_KEY", raising=False)
    with pytest.raises(auth.AuthUnavailable):
        auth.sign_in("a@example.test", "pass")


# ---- Errors and limits ----

def test_unexpected_errors_hide_details(client, monkeypatch):
    login(client, "viewer@example.test", "viewer-pass-1")

    def boom(token):
        raise RuntimeError("secret internal detail")

    monkeypatch.setattr(auth, "validated_user", boom)
    auth._cache.clear()                     # force the check with Supabase, which now fails
    res = client.get("/timeline")
    assert res.status_code == 500
    assert "secret internal detail" not in res.text
    assert "logged" in res.json()["detail"]


def test_api_rate_limit_applies_to_data_routes(client, data_dir):
    limited = TestClient(create_app(str(data_dir), api_rate_limit=20), raise_server_exceptions=False)
    login(limited, "analyst@example.test", "analyst-pass-1")
    codes = [limited.get("/timeline?limit=1").status_code for _ in range(25)]
    assert codes[0] == 200
    assert 429 in codes


# ---- Team datasets ----

def _upload(client, content, name="Case A", filename="flows.csv"):
    return client.post("/datasets", data={"name": name},
                       files={"file": (filename, content, "text/csv")})


def _check(client, dataset_id, content):
    return client.post(f"/datasets/{dataset_id}/check",
                       files={"file": ("copy.csv", content, "text/csv")})


def _original(data_dir):
    return (data_dir / "analyzed_evidence.csv").read_bytes()


def _tampered(data_dir):
    return (data_dir / "tampered_evidence.csv").read_bytes()


def test_viewer_without_team_cannot_upload(client, data_dir):
    login(client, "viewer@example.test", "viewer-pass-1")
    assert _upload(client, _original(data_dir)).status_code == 403


def test_viewer_on_a_team_cannot_upload_but_can_list(client, data_dir):
    login(client, "teamviewer@example.test", "teamviewer-pass-1")
    assert _upload(client, _original(data_dir)).status_code == 403
    assert client.get("/datasets").status_code == 200


def test_admin_without_a_team_is_asked_to_get_one(client, data_dir):
    login(client, "admin@example.test", "admin-pass-1")
    res = _upload(client, _original(data_dir))
    assert res.status_code == 403
    assert "no team" in res.json()["detail"]


def test_investigator_uploads_and_the_dataset_is_sealed(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    res = _upload(client, _original(data_dir), name="Case A")
    assert res.status_code == 200
    body = res.json()
    assert body["rows"] == 2500
    assert body["team"] == "team-a"
    assert "chain" not in body                      # the chain is stored on the server, not sent back
    listed = client.get("/datasets").json()
    assert [d["id"] for d in listed["datasets"]] == [body["id"]]


def test_copy_check_reports_the_altered_rows(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    res = _check(client, dataset["id"], _tampered(data_dir))
    assert res.status_code == 200
    body = res.json()
    assert body["altered_rows"] == TAMPER_ROWS
    assert body["stored_original_intact"] is True


def test_identical_copy_has_no_altered_rows(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    body = _check(client, dataset["id"], _original(data_dir)).json()
    assert body["altered_count"] == 0


def test_other_team_cannot_see_or_check_a_dataset(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    login(client, "other@example.test", "other-pass-1")
    assert client.get("/datasets").json()["datasets"] == []
    res = _check(client, dataset["id"], _original(data_dir))
    assert res.status_code == 404                   # same answer as an unknown id


def test_admin_sees_every_team(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    login(client, "admin@example.test", "admin-pass-1")
    ids = [d["id"] for d in client.get("/datasets").json()["datasets"]]
    assert dataset["id"] in ids


def test_teammate_viewer_sees_the_team_dataset_but_cannot_check(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    login(client, "teamviewer@example.test", "teamviewer-pass-1")
    ids = [d["id"] for d in client.get("/datasets").json()["datasets"]]
    assert dataset["id"] in ids
    assert _check(client, dataset["id"], _original(data_dir)).status_code == 403


def test_upload_missing_columns_is_refused(client):
    login(client, "analyst@example.test", "analyst-pass-1")
    res = _upload(client, b"a,b\n1,2\n")
    assert res.status_code == 400
    assert "missing these columns" in res.json()["detail"]


def test_upload_that_is_not_csv_is_refused(client):
    login(client, "analyst@example.test", "analyst-pass-1")
    assert _upload(client, b"\x89PNG\r\n\x1a\n\x00\x00").status_code == 400


def test_empty_upload_and_blank_name_are_refused(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    assert _upload(client, b"").status_code == 400
    assert _upload(client, _original(data_dir), name="   ").status_code == 400


def test_failed_upload_leaves_no_folder_behind(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    _upload(client, b"a,b\n1,2\n")
    folder = data_dir / "datasets"
    assert not folder.exists() or not any(folder.iterdir())


def test_changing_the_stored_original_is_detected(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    stored = data_dir / "datasets" / dataset["id"] / "original.csv"
    stored.write_bytes(_tampered(data_dir))         # someone edits the server copy directly
    body = _check(client, dataset["id"], _original(data_dir)).json()
    assert body["stored_original_intact"] is False  # the server copy no longer matches its seal
    assert body["altered_count"] == 0               # the uploaded copy itself is still correct


def test_seal_survives_a_restart(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    restarted = TestClient(create_app(str(data_dir)), raise_server_exceptions=False)
    login(restarted, "analyst@example.test", "analyst-pass-1")
    body = _check(restarted, dataset["id"], _tampered(data_dir)).json()
    assert body["altered_rows"] == TAMPER_ROWS


def test_dataset_routes_need_sign_in(client):
    assert client.get("/datasets").status_code == 401
    assert client.post("/datasets/" + "0" * 32 + "/check").status_code == 401


def test_invalid_dataset_id_is_not_found(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    assert _check(client, "not-a-real-id", _original(data_dir)).status_code == 404


# ---- Timeline search ----

def test_timeline_text_search_matches_label_and_category(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    body = client.get("/timeline?q=ddos&limit=1").json()
    assert body["matched"] == 500                    # DDoS is every 5th row of 2,500


def test_timeline_anomalies_only(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    body = client.get("/timeline?anomalies=true&limit=500").json()
    assert body["matched"] == 250                    # every 10th row is flagged
    assert all(e["is_anomaly"] for e in body["events"])


def test_timeline_label_filter(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    body = client.get("/timeline?label=Port%20Scanning&limit=1").json()
    assert body["matched"] == 500
    assert "Port Scanning" in body["labels"]


def test_timeline_paging_and_no_match(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    last_page = client.get("/timeline?offset=2490&limit=100").json()
    assert last_page["matched"] == 2500
    assert len(last_page["events"]) == 10
    assert client.get("/timeline?label=DoS&anomalies=true").json()["matched"] == 0   # no flow is both


def test_timeline_search_text_is_length_limited(client):
    login(client, "viewer@example.test", "viewer-pass-1")
    assert client.get("/timeline?q=" + "x" * 101).status_code == 422


# ---- Chain of custody ----

def _custody_path(data_dir, dataset_id):
    return data_dir / "datasets" / dataset_id / "custody.jsonl"


def test_upload_and_check_are_logged_in_order(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    _check(client, dataset["id"], _tampered(data_dir))
    body = client.get(f"/datasets/{dataset['id']}/custody").json()
    assert [e["action"] for e in body["entries"]] == ["uploaded", "checked"]
    assert body["intact"] is True
    assert body["entries"][1]["details"]["altered_count"] == len(TAMPER_ROWS)
    assert len(body["entries"][1]["details"]["copy_sha256"]) == 64


def test_edited_custody_log_is_detected(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    _check(client, dataset["id"], _original(data_dir))
    path = _custody_path(data_dir, dataset["id"])
    path.write_text(path.read_text().replace('"altered_count": 0', '"altered_count": 9'), encoding="utf-8")
    body = client.get(f"/datasets/{dataset['id']}/custody").json()
    assert body["intact"] is False
    assert "altered" in body["message"]


def test_custody_log_is_hidden_from_other_teams(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    login(client, "other@example.test", "other-pass-1")
    assert client.get(f"/datasets/{dataset['id']}/custody").status_code == 404


# ---- Reports ----

def test_report_is_a_downloadable_html_file(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir), name="Case A").json()
    res = client.post(f"/datasets/{dataset['id']}/check?format=report",
                      files={"file": ("copy.csv", _tampered(data_dir), "text/csv")})
    assert res.status_code == 200
    assert res.headers["content-type"].startswith("text/html")
    assert "attachment" in res.headers["content-disposition"]
    assert "Evidence check report" in res.text
    assert ", ".join(str(r) for r in TAMPER_ROWS) in res.text
    assert "No changes detected" not in res.text


def test_report_escapes_names_from_the_upload(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir), name="<script>alert(1)</script>").json()
    res = client.post(f"/datasets/{dataset['id']}/check?format=report",
                      files={"file": ("<img src=x>.csv", _original(data_dir), "text/csv")})
    assert "<script>alert(1)</script>" not in res.text
    assert "&lt;script&gt;" in res.text
    assert "<img src=x>" not in res.text


def test_check_default_format_is_still_json(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    res = _check(client, dataset["id"], _original(data_dir))
    assert res.headers["content-type"].startswith("application/json")
    assert len(res.json()["copy_sha256"]) == 64


# ---- Cases ----

def _new_case(client, title="Investigation 1"):
    return client.post("/cases", data={"title": title, "description": "Suspected DoS on the gateway"})


def test_investigator_creates_a_case_and_adds_a_dataset(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    case = _new_case(client).json()
    dataset = _upload(client, _original(data_dir)).json()
    res = client.post(f"/cases/{case['id']}/datasets", data={"dataset_id": dataset["id"]})
    assert res.status_code == 200
    body = res.json()
    assert [d["id"] for d in body["datasets"]] == [dataset["id"]]
    assert body["datasets"][0]["custody_intact"] is True
    actions = [e["action"] for e in client.get(f"/datasets/{dataset['id']}/custody").json()["entries"]]
    assert actions == ["uploaded", "added_to_case"]


def test_adding_the_same_dataset_twice_is_harmless(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    case = _new_case(client).json()
    dataset = _upload(client, _original(data_dir)).json()
    client.post(f"/cases/{case['id']}/datasets", data={"dataset_id": dataset["id"]})
    body = client.post(f"/cases/{case['id']}/datasets", data={"dataset_id": dataset["id"]}).json()
    assert len(body["datasets"]) == 1


def test_case_is_hidden_from_other_teams(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    case = _new_case(client).json()
    login(client, "other@example.test", "other-pass-1")
    assert client.get("/cases").json()["cases"] == []
    assert client.get(f"/cases/{case['id']}").status_code == 404


def test_other_team_cannot_add_its_dataset_to_a_case(client, data_dir):
    login(client, "analyst@example.test", "analyst-pass-1")
    case = _new_case(client).json()
    login(client, "other@example.test", "other-pass-1")
    dataset = _upload(client, _original(data_dir)).json()
    res = client.post(f"/cases/{case['id']}/datasets", data={"dataset_id": dataset["id"]})
    assert res.status_code == 404                  # the case is not visible to team-b


def test_viewer_cannot_create_a_case(client):
    login(client, "teamviewer@example.test", "teamviewer-pass-1")
    assert _new_case(client).status_code == 403


def test_case_title_is_required(client):
    login(client, "analyst@example.test", "analyst-pass-1")
    assert _new_case(client, title="   ").status_code == 400


def test_case_routes_need_sign_in(client):
    assert client.get("/cases").status_code == 401


# ---- Supabase's two kinds of 400 ----

class _SupabaseAnswer:
    def __init__(self, status, body):
        self.status_code = status
        self._body = body
        self.content = b"x"

    def json(self):
        return self._body


def _stub_supabase(monkeypatch, status, body):
    monkeypatch.setenv("SUPABASE_URL", "https://example.supabase.test")
    monkeypatch.setenv("SUPABASE_PUBLISHABLE_KEY", "test-publishable-key")
    monkeypatch.setattr(auth.httpx, "post", lambda *a, **k: _SupabaseAnswer(status, body))


def test_wrong_password_is_not_reported_as_unconfirmed(monkeypatch):
    _stub_supabase(monkeypatch, 400, {"code": 400, "error_code": "invalid_credentials"})
    assert auth.sign_in("a@example.test", "wrong") is None


def test_unconfirmed_email_raises_its_own_error(monkeypatch):
    _stub_supabase(monkeypatch, 400, {"code": 400, "error_code": "email_not_confirmed"})
    with pytest.raises(auth.EmailNotConfirmed):
        auth.sign_in("a@example.test", "right-password")


def test_unconfirmed_email_message_reaches_the_page(monkeypatch, client):
    def refuse(email, password):
        raise auth.EmailNotConfirmed()
    monkeypatch.setattr(auth, "sign_in", refuse)
    res = login(client, "new@example.test", "right-password")
    assert res.status_code == 403
    assert "not confirmed" in res.json()["detail"]


# ---- Monitoring ----

def test_health_reports_chain_and_config_without_evidence(client):
    body = client.get("/health").json()
    assert body["status"] == "ok"
    assert body["chain_intact"] is True
    assert "supabase_configured" in body
    assert "events" not in body and "label" not in str(body)


def test_admin_log_is_refused_to_investigators(client):
    login(client, "analyst@example.test", "analyst-pass-1")
    assert client.get("/admin/logs").status_code == 403


def test_admin_can_read_the_recent_log_without_secrets(client):
    login(client, "analyst@example.test", "analyst-pass-1")
    login(client, "admin@example.test", "admin-pass-1")
    body = client.get("/admin/logs?lines=50").json()
    assert body["lines"], "the log should hold at least the sign-in lines"
    joined = "\n".join(body["lines"])
    assert "admin-pass-1" not in joined and "analyst-pass-1" not in joined
    assert "analyst@example.test" not in joined       # accounts are logged by id, never by email
