import re
import sqlite3
from fastapi.testclient import TestClient

from app.database import Database
from app.main import create_app
from app.security import hash_password
from conftest import ATTACK, NORMAL, PW, auth, login, make_settings, traffic


# ---------- authentication
def test_login_success_and_no_secrets_leak(client):
    r = login(client)
    assert r.status_code == 200
    body = r.json()
    assert body["user"]["role"] == "admin"
    assert "password" not in r.text and "scrypt" not in r.text


def test_smtp_email_verification_and_password_reset(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr("app.email_service.send_email", lambda settings, recipient, subject, body:
                        sent.append((recipient, subject, body)))
    settings = make_settings(
        tmp_path, smtp_host="smtp.example.test", smtp_from="observatory@example.test",
        admin_email="admin@example.test",
    )
    with TestClient(create_app(settings)) as c:
        admin_token = re.search(r"token=([\w-]+)", sent[0][2]).group(1)
        assert c.post("/api/auth/login", json={"username": "admin", "password": PW}).status_code == 403
        assert c.post("/api/auth/verify-email", json={"token": admin_token}).status_code == 200
        admin = auth(c)

        legacy = c.app.state.ctx.repo.create_user("legacy", hash_password(PW), "viewer")
        updated = c.patch(f"/api/admin/users/{legacy['id']}", headers=admin, json={"email": "legacy@example.test"})
        assert updated.status_code == 200 and not updated.json()["email_verified"]
        legacy_token = re.search(r"token=([\w-]+)", sent[-1][2]).group(1)
        assert c.post("/api/auth/verify-email", json={"token": legacy_token}).status_code == 200
        assert c.post("/api/auth/login", json={"username": "legacy", "password": PW}).status_code == 200

        assert c.post("/api/admin/users", headers=admin, json={
            "username": "member", "password": PW, "role": "operator",
        }).status_code == 422
        created = c.post("/api/admin/users", headers=admin, json={
            "username": "member", "email": "Member@example.test", "password": PW, "role": "operator",
        })
        assert created.status_code == 201
        assert created.json()["email"] == "member@example.test"
        assert c.post("/api/auth/login", json={"username": "member", "password": PW}).status_code == 403
        verify_token = re.search(r"token=([\w-]+)", sent[-1][2]).group(1)
        assert c.post("/api/auth/verify-email", json={"token": verify_token}).status_code == 200
        member = auth(c, "member")

        forgot = c.post("/api/auth/forgot-password", json={"email": "MEMBER@example.test"})
        assert forgot.status_code == 202
        old_reset_token = re.search(r"token=([\w-]+)", sent[-1][2]).group(1)
        email_change = c.patch(f"/api/admin/users/{created.json()['id']}", headers=admin,
                               json={"email": "member-new@example.test"})
        assert email_change.status_code == 200 and not email_change.json()["email_verified"]
        new_verify_token = re.search(r"token=([\w-]+)", sent[-1][2]).group(1)
        assert c.post("/api/auth/verify-email", json={"token": new_verify_token}).status_code == 200
        member = auth(c, "member")
        assert c.post("/api/auth/reset-password", json={
            "token": old_reset_token, "password": "OtherStr0ngPass!",
        }).status_code == 400

        forgot = c.post("/api/auth/forgot-password", json={"email": "member-new@example.test"})
        reset_token = re.search(r"token=([\w-]+)", sent[-1][2]).group(1)
        assert c.post("/api/auth/forgot-password", json={"email": "unknown@example.test"}).json() == forgot.json()
        assert c.get("/api/auth/me", headers=member).status_code == 200
        assert c.post("/api/auth/reset-password", json={"token": reset_token, "password": "NewStr0ngPass!"}).status_code == 200
        assert c.get("/api/auth/me", headers=member).status_code == 401
        assert c.post("/api/auth/reset-password", json={"token": reset_token, "password": "OtherStr0ngPass!"}).status_code == 400
        assert c.post("/api/auth/login", json={"username": "member", "password": PW}).status_code == 401
        assert c.post("/api/auth/login", json={"username": "member", "password": "NewStr0ngPass!"}).status_code == 200

        registered = c.post("/api/auth/register", json={
            "username": "newviewer", "email": "newviewer@example.test", "password": "ViewerPass123!",
        })
        assert registered.status_code == 202
        registration_token = re.search(r"token=([\w-]+)", sent[-1][2]).group(1)
        assert c.post("/api/auth/login", json={"username": "newviewer", "password": "ViewerPass123!"}).status_code == 403
        assert c.post("/api/auth/verify-email", json={"token": registration_token}).status_code == 200
        registered_login = c.post("/api/auth/login", json={"username": "newviewer", "password": "ViewerPass123!"})
        assert registered_login.status_code == 200 and registered_login.json()["user"]["role"] == "viewer"
        assert c.post("/api/traffic", headers={"Authorization": f"Bearer {registered_login.json()['token']}"},
                      json=NORMAL()).status_code == 403

        duplicate_username = c.post("/api/auth/register", json={
            "username": "newviewer", "email": "other@example.test", "password": "ViewerPass123!",
        })
        duplicate_email = c.post("/api/auth/register", json={
            "username": "another", "email": "newviewer@example.test", "password": "ViewerPass123!",
        })
        assert duplicate_username.status_code == duplicate_email.status_code == 202
        assert duplicate_username.json() == duplicate_email.json() == registered.json()


def test_existing_database_migrates_email_auth_schema(tmp_path):
    path = tmp_path / "legacy.db"
    conn = sqlite3.connect(path)
    conn.execute(
        "CREATE TABLE users(id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, "
        "role TEXT NOT NULL, is_active INTEGER NOT NULL DEFAULT 1, failed_logins INTEGER NOT NULL DEFAULT 0, "
        "locked_until TEXT, created_at TEXT NOT NULL)"
    )
    conn.commit()
    conn.close()

    db = Database(str(path))
    db.init_schema()
    with db.read() as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
        token_table = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='auth_tokens'").fetchone()
    assert {"email", "email_verified"} <= columns
    assert token_table is not None


def test_login_failure_is_generic(client):
    a = login(client, "admin", "wrong-password-1")
    b = login(client, "ghost", "wrong-password-1")
    assert a.status_code == b.status_code == 401
    assert a.json()["error"]["code"] == b.json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert a.json()["error"]["message"] == b.json()["error"]["message"]


def test_account_lockout_after_repeated_failures(client):
    for _ in range(5):
        login(client, "admin", "bad-password-123")
    assert login(client).status_code == 401  # correct password but locked


def test_login_rate_limit(tmp_path):
    with TestClient(create_app(make_settings(tmp_path, rate_limit_enabled=True, rate_login=3, login_max_failures=99))) as c:
        codes = [login(c, "x", "bad-password-123").status_code for _ in range(5)]
    assert codes[:3] == [401] * 3 and codes[3:] == [429, 429]


def test_logout_revokes_session(client, admin):
    assert client.get("/api/auth/me", headers=admin).status_code == 200
    client.post("/api/auth/logout", headers=admin)
    assert client.get("/api/auth/me", headers=admin).status_code == 401


def test_session_expiry(tmp_path):
    with TestClient(create_app(make_settings(tmp_path, session_ttl_minutes=-1))) as c:
        h = auth(c)
        assert c.get("/api/auth/me", headers=h).status_code == 401


# ---------- authorization
def test_unauthenticated_rejected(client):
    assert client.get("/api/results").status_code == 401
    assert client.post("/api/traffic", json=NORMAL()).status_code == 401


def test_viewer_cannot_submit_and_denial_is_logged(client, admin, viewer):
    r = client.post("/api/traffic", headers=viewer, json=NORMAL())
    assert r.status_code == 403 and r.json()["error"]["code"] == "FORBIDDEN"
    events = client.get("/api/admin/audit?action=authz.denied", headers=admin).json()["items"]
    assert any(e["target"] == "POST /api/traffic" for e in events)


def test_operator_cannot_use_admin_endpoints(client, operator):
    assert client.get("/api/admin/audit", headers=operator).status_code == 403
    assert client.put("/api/config", headers=operator, json={}).status_code == 403
    assert client.post("/api/admin/users", headers=operator, json={}).status_code == 403


def test_viewer_sees_restricted_results(client, operator, viewer):
    b = client.post("/api/traffic", headers=operator, json=ATTACK()).json()["batch_id"]
    rid = client.post(f"/api/analysis/{b}/run", headers=operator).json()["id"]
    v = client.get(f"/api/results/{rid}", headers=viewer).json()
    assert set(v) == {"id", "classification", "severity", "recommended_action", "created_at"}
    assert "rules" in client.get(f"/api/results/{rid}", headers=operator).json()


# ---------- validation / safe errors
def test_rejects_public_ip_bad_path_unknown_field(client, operator):
    for mutate in (
        lambda p: p["events"][0].update(source_ip="8.8.8.8"),
        lambda p: p["events"][0].update(path="/a b;drop"),
        lambda p: p["events"][0].update(method="TRACE"),
        lambda p: p["events"][0].update(extra="x"),
        lambda p: p.update(scenario_label="<script>"),
        lambda p: p.update(events=[]),
    ):
        p = NORMAL()
        mutate(p)
        r = client.post("/api/traffic", headers=operator, json=p)
        assert r.status_code == 422 and r.json()["error"]["code"] == "VALIDATION_ERROR", r.text


def test_too_many_events(client, operator):
    r = client.post("/api/traffic", headers=operator, json=traffic(5001, 10))
    assert r.status_code == 422


def test_oversized_body_413(client, operator):
    r = client.post("/api/traffic", headers={**operator, "Content-Type": "application/json"}, content=b"x" * 1_100_000)
    assert r.status_code == 413 and r.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_validation_error_does_not_echo_password(client):
    r = client.post("/api/auth/login", json={"username": "a", "password": "p" * 300})
    assert r.status_code == 422 and "ppppp" not in r.text


def test_internal_error_hides_stack_trace(settings, monkeypatch):
    app = create_app(settings)
    with TestClient(app, raise_server_exceptions=False) as c:
        h = auth(c)
        monkeypatch.setattr(app.state.ctx.repo, "list_results", lambda *a, **k: 1 / 0)
        r = c.get("/api/results", headers=h)
    assert r.status_code == 500 and r.json()["error"]["code"] == "INTERNAL_ERROR"
    assert "Traceback" not in r.text and "ZeroDivision" not in r.text


def test_sql_injection_in_filters_is_inert(client, operator):
    r = client.get("/api/results?batch_id=' OR 1=1 --", headers=operator)
    assert r.status_code == 200 and r.json()["items"] == []
    assert client.get("/api/results?severity=high'--", headers=operator).status_code == 400


# ---------- csv import
CSV = "offset_ms,source_ip,path,method,status\n0,10.0.0.1,/a,GET,200\n10,10.0.0.2,/b,POST,404\n"


def up(client, h, data, name="t.csv", ctype="text/csv"):
    return client.post("/api/traffic/import", headers=h, data={"scenario_label": "csv"}, files={"file": (name, data, ctype)})


def test_csv_import_ok_and_rejections(client, operator):
    assert up(client, operator, CSV).status_code == 201
    assert up(client, operator, CSV, name="t.exe").status_code == 400
    assert up(client, operator, CSV, ctype="application/x-msdownload").status_code == 400
    assert up(client, operator, "a,b\n1,2\n").json()["error"]["code"] == "MALFORMED_FILE"
    assert up(client, operator, CSV.replace("10.0.0.1", "8.8.8.8")).json()["error"]["code"] == "VALIDATION_ERROR"
    assert up(client, operator, b"offset_ms\x00").status_code == 400


# ---------- detection workflow + traceability
def test_normal_vs_attack(client, operator):
    n = client.post("/api/traffic", headers=operator, json=NORMAL()).json()["batch_id"]
    a = client.post("/api/traffic", headers=operator, json=ATTACK()).json()["batch_id"]
    rn = client.post(f"/api/analysis/{n}/run", headers=operator).json()
    ra = client.post(f"/api/analysis/{a}/run", headers=operator).json()
    assert rn["classification"] == "normal" and rn["severity"] == "none" and rn["alert_id"] is None
    assert ra["classification"] == "attack" and ra["recommended_action"] == "block" and ra["alert_id"]
    assert any(r["name"] == "global_rps_attack" and r["triggered"] for r in ra["rules"])
    assert ra["reasons"] and ra["engine"]["version"] and ra["config_version"] == 1
    assert ra["metrics"]["detection_delay_ms"] is not None


def test_alert_ack_and_filters(client, operator):
    a = client.post("/api/traffic", headers=operator, json=ATTACK()).json()["batch_id"]
    client.post(f"/api/analysis/{a}/run", headers=operator)
    al = client.get("/api/alerts?status=open", headers=operator).json()["items"]
    assert len(al) == 1
    assert client.post(f"/api/alerts/{al[0]['id']}/ack", headers=operator).json()["status"] == "acknowledged"
    assert client.get("/api/alerts?status=open", headers=operator).json()["items"] == []
    assert len(client.get("/api/results?severity=critical", headers=operator).json()["items"]) == 1


def test_unknown_ids_404(client, operator):
    assert client.post("/api/analysis/nope/run", headers=operator).status_code == 404
    assert client.get("/api/results/nope", headers=operator).status_code == 404


def test_config_change_requires_confirm_and_is_traceable(client, admin, operator):
    cfg = client.get("/api/config", headers=operator).json()
    params = {**cfg["params"], "rps_attack": 100000, "rps_suspicious": 90000}
    r = client.put("/api/config", headers=admin, json={"params": params, "reason": "raise thresholds", "confirm": False})
    assert r.status_code == 400 and r.json()["error"]["code"] == "CONFIRMATION_REQUIRED"
    assert client.put("/api/config", headers=admin, json={"params": {**params, "rps_attack": 10}, "reason": "bad", "confirm": True}).status_code == 422
    assert client.put("/api/config", headers=admin, json={"params": params, "reason": "raise thresholds", "confirm": True}).json()["version"] == 2
    b = client.post("/api/traffic", headers=operator, json=ATTACK()).json()["batch_id"]
    res = client.post(f"/api/analysis/{b}/run", headers=operator).json()
    assert res["classification"] == "normal" and res["config_version"] == 2
    ev = client.get("/api/admin/audit?action=config.change", headers=admin).json()["items"][0]
    assert ev["detail"]["changes"]["rps_attack"]["new"] == 100000 and ev["detail"]["reason"] == "raise thresholds"


def test_repeated_submission_flagged_not_rejected(client, operator):
    p = NORMAL()
    a = client.post("/api/traffic", headers=operator, json=p).json()
    b = client.post("/api/traffic", headers=operator, json=p).json()
    assert a["duplicate_of"] is None and b["duplicate_of"] == a["batch_id"] and a["batch_id"] != b["batch_id"]


def test_submit_rate_limit(tmp_path):
    with TestClient(create_app(make_settings(tmp_path, rate_limit_enabled=True, rate_submit=2))) as c:
        h = auth(c)
        codes = [c.post("/api/traffic", headers=h, json=NORMAL()).status_code for _ in range(4)]
    assert codes == [201, 201, 429, 429]


# ---------- export
def test_export_json_csv_and_formula_injection(client, operator):
    b = client.post("/api/traffic", headers=operator, json=NORMAL()).json()["batch_id"]
    client.post(f"/api/analysis/{b}/run", headers=operator)
    j = client.get("/api/reports/export?format=json", headers=operator).json()
    assert len(j["rows"]) == 1 and "created_by" not in j["rows"][0]
    c = client.get("/api/reports/export?format=csv", headers=operator)
    assert c.headers["content-type"].startswith("text/csv") and "result_id" in c.text
    assert client.get("/api/reports/export?format=xml", headers=operator).status_code == 400
    from app.routes.results import _csv_safe
    assert _csv_safe("=1+1") == "'=1+1" and _csv_safe("@x") == "'@x" and _csv_safe("ok") == "ok"


# ---------- audit trail
def test_audit_chain_valid_and_append_only(settings, client, admin, operator):
    client.post("/api/traffic", headers=operator, json=NORMAL())
    v = client.get("/api/admin/audit/verify", headers=admin).json()
    assert v["valid"] and v["checked"] >= 4
    con = sqlite3.connect(settings.db_path)
    for sql in ("UPDATE audit_events SET outcome='x'", "DELETE FROM audit_events"):
        try:
            con.execute(sql)
            raise AssertionError("audit table was modified")
        except sqlite3.DatabaseError as e:
            assert "append-only" in str(e)
    con.close()


def test_audit_tamper_detected(settings, client, admin):
    con = sqlite3.connect(settings.db_path)
    con.execute("DROP TRIGGER audit_no_update")          # attacker with raw DB access
    con.execute("UPDATE audit_events SET outcome='failure' WHERE seq=1")
    con.commit(); con.close()
    v = client.get("/api/admin/audit/verify", headers=admin).json()
    assert v["valid"] is False and v["first_bad_seq"] == 1


def test_audit_has_no_secrets(client, admin):
    login(client, "admin", "wrong-password-1")
    blob = str(client.get("/api/admin/audit", headers=admin).json())
    assert PW not in blob and "wrong-password-1" not in blob and "scrypt$" not in blob


# ---------- persistence / recovery
def test_recovery_after_restart(settings):
    with TestClient(create_app(settings)) as c:
        h = auth(c)
        b = c.post("/api/traffic", headers=h, json=ATTACK()).json()["batch_id"]
        rid = c.post(f"/api/analysis/{b}/run", headers=h).json()["id"]
    with TestClient(create_app(settings)) as c2:         # "restart"
        assert c2.get("/api/auth/me", headers=h).status_code == 200      # session survives
        assert c2.get(f"/api/results/{rid}", headers=h).json()["classification"] == "attack"
        assert c2.get("/api/admin/audit/verify", headers=h).json()["valid"]
        assert len(c2.get("/api/admin/users", headers=h).json()["items"]) == 1   # no duplicate bootstrap


# ---------- user admin
def test_deactivate_user_kills_session(client, admin, operator):
    uid = [u for u in client.get("/api/admin/users", headers=admin).json()["items"] if u["username"] == "oper"][0]["id"]
    assert client.patch(f"/api/admin/users/{uid}", headers=admin, json={"is_active": False}).status_code == 200
    assert client.get("/api/auth/me", headers=operator).status_code == 401
    assert login(client, "oper").status_code == 401


def test_cannot_disable_self_weak_password_duplicate(client, admin):
    me = client.get("/api/auth/me", headers=admin).json()["id"]
    assert client.patch(f"/api/admin/users/{me}", headers=admin, json={"is_active": False}).json()["error"]["code"] == "CANNOT_DISABLE_SELF"
    assert client.post("/api/admin/users", headers=admin, json={"username": "bob", "password": "short1", "role": "viewer"}).status_code == 422
    assert client.post("/api/admin/users", headers=admin, json={"username": "admin", "password": PW, "role": "viewer"}).status_code == 409


def test_security_headers_and_health(client):
    r = client.get("/api/health")
    assert r.json() == {"status": "ok"} and r.headers["x-content-type-options"] == "nosniff" and r.headers["x-request-id"]
