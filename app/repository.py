"""Repository layer: all SQL lives here, always parameterized."""
import json
import sqlite3
from datetime import timedelta

from .security import iso, new_id, now, now_iso


def _user(r):
    return dict(r) if r else None


class Repository:
    def __init__(self, db):
        self.db = db

    # ---- users / sessions
    def count_users(self):
        with self.db.read() as c:
            return c.execute("SELECT COUNT(*) n FROM users").fetchone()["n"]

    def create_user(self, username, password_hash, role, email=None):
        uid = new_id()
        with self.db.tx() as c:
            c.execute("INSERT INTO users(id,username,email,password_hash,role,created_at) VALUES(?,?,?,?,?,?)",
                      (uid, username, email, password_hash, role, now_iso()))
        return self.get_user(uid)

    def get_user(self, uid):
        with self.db.read() as c:
            return _user(c.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone())

    def get_user_by_username(self, username):
        with self.db.read() as c:
            return _user(c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone())

    def get_user_by_email(self, email):
        with self.db.read() as c:
            return _user(c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone())

    def list_users(self):
        with self.db.read() as c:
            rows = c.execute("SELECT id,username,email,email_verified,role,is_active,created_at FROM users ORDER BY created_at").fetchall()
        return [dict(r) for r in rows]

    def set_user_email(self, uid, email):
        with self.db.tx() as c:
            c.execute("UPDATE users SET email=?,email_verified=0 WHERE id=?", (email, uid))
            c.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (uid,))
            c.execute("DELETE FROM auth_tokens WHERE user_id=? AND used_at IS NULL", (uid,))
        return self.get_user(uid)

    def create_auth_token(self, uid, token_hash, purpose, expires_at):
        with self.db.tx() as c:
            c.execute("DELETE FROM auth_tokens WHERE user_id=? AND purpose=? AND used_at IS NULL", (uid, purpose))
            c.execute("DELETE FROM auth_tokens WHERE expires_at<=? OR used_at IS NOT NULL", (now_iso(),))
            c.execute("INSERT INTO auth_tokens(token_hash,user_id,purpose,created_at,expires_at) VALUES(?,?,?,?,?)",
                      (token_hash, uid, purpose, now_iso(), expires_at))

    def has_valid_auth_token(self, uid, purpose, now_str):
        with self.db.read() as c:
            row = c.execute(
                "SELECT 1 FROM auth_tokens WHERE user_id=? AND purpose=? AND used_at IS NULL AND expires_at>? LIMIT 1",
                (uid, purpose, now_str)).fetchone()
        return row is not None

    def verify_email_token(self, token_hash, now_str):
        with self.db.tx() as c:
            token = c.execute(
                "SELECT user_id FROM auth_tokens WHERE token_hash=? AND purpose='verify_email' AND used_at IS NULL AND expires_at>?",
                (token_hash, now_str)).fetchone()
            if not token:
                return None
            c.execute("UPDATE auth_tokens SET used_at=? WHERE token_hash=?", (now_str, token_hash))
            c.execute("UPDATE users SET email_verified=1 WHERE id=?", (token["user_id"],))
        return self.get_user(token["user_id"])

    def reset_password_with_token(self, token_hash, now_str, password_hash):
        with self.db.tx() as c:
            token = c.execute(
                "SELECT user_id FROM auth_tokens WHERE token_hash=? AND purpose='password_reset' AND used_at IS NULL AND expires_at>?",
                (token_hash, now_str)).fetchone()
            if not token:
                return None
            uid = token["user_id"]
            c.execute("UPDATE auth_tokens SET used_at=? WHERE token_hash=?", (now_str, token_hash))
            c.execute("UPDATE users SET password_hash=?,failed_logins=0,locked_until=NULL WHERE id=?",
                      (password_hash, uid))
            c.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (uid,))
        return self.get_user(uid)

    def set_user_active(self, uid, active):
        with self.db.tx() as c:
            c.execute("UPDATE users SET is_active=? WHERE id=?", (1 if active else 0, uid))
            if not active:
                c.execute("UPDATE sessions SET revoked=1 WHERE user_id=?", (uid,))

    def record_failed_login(self, user, max_failures, lock_minutes):
        n = user["failed_logins"] + 1
        locked = None
        if n >= max_failures:
            locked, n = iso(now() + timedelta(minutes=lock_minutes)), 0
        with self.db.tx() as c:
            c.execute("UPDATE users SET failed_logins=?, locked_until=? WHERE id=?", (n, locked, user["id"]))
        return locked is not None

    def reset_failed_logins(self, uid):
        with self.db.tx() as c:
            c.execute("UPDATE users SET failed_logins=0, locked_until=NULL WHERE id=?", (uid,))

    def create_session(self, uid, token_hash, expires_at):
        with self.db.tx() as c:
            c.execute("INSERT INTO sessions(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)",
                      (token_hash, uid, now_iso(), expires_at))

    def get_session_user(self, token_hash, now_str):
        with self.db.read() as c:
            r = c.execute(
                "SELECT u.id,u.username,u.role FROM sessions s JOIN users u ON u.id=s.user_id"
                " WHERE s.token_hash=? AND s.revoked=0 AND s.expires_at>? AND u.is_active=1",
                (token_hash, now_str)).fetchone()
        return dict(r) if r else None

    def revoke_session(self, token_hash):
        with self.db.tx() as c:
            c.execute("UPDATE sessions SET revoked=1 WHERE token_hash=?", (token_hash,))

    # ---- configuration (versioned, append-only)
    def current_config(self):
        with self.db.read() as c:
            r = c.execute("SELECT * FROM configurations ORDER BY version DESC LIMIT 1").fetchone()
        return self._cfg(r) if r else None

    def add_config(self, params: dict, reason, user_id):
        with self.db.tx() as c:
            cur = c.execute("INSERT INTO configurations(params_json,reason,changed_by,created_at) VALUES(?,?,?,?)",
                            (json.dumps(params, sort_keys=True), reason, user_id, now_iso()))
            v = cur.lastrowid
        return self.get_config(v)

    def get_config(self, version):
        with self.db.read() as c:
            return self._cfg(c.execute("SELECT * FROM configurations WHERE version=?", (version,)).fetchone())

    def config_history(self, limit=50):
        with self.db.read() as c:
            rows = c.execute("SELECT * FROM configurations ORDER BY version DESC LIMIT ?", (limit,)).fetchall()
        return [self._cfg(r) for r in rows]

    @staticmethod
    def _cfg(r):
        return {"version": r["version"], "params": json.loads(r["params_json"]), "reason": r["reason"],
                "changed_by": r["changed_by"], "created_at": r["created_at"]}

    # ---- traffic
    def insert_batch(self, batch: dict, events: list[dict]):
        with self.db.tx() as c:
            dup = c.execute("SELECT id FROM traffic_batches WHERE payload_sha256=? ORDER BY created_at LIMIT 1",
                            (batch["payload_sha256"],)).fetchone()
            c.execute(
                "INSERT INTO traffic_batches(id,scenario_label,event_count,duration_ms,payload_sha256,source,submitted_by,created_at)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (batch["id"], batch["scenario_label"], batch["event_count"], batch["duration_ms"],
                 batch["payload_sha256"], batch["source"], batch["submitted_by"], batch["created_at"]))
            c.executemany(
                "INSERT INTO traffic_events(batch_id,offset_ms,source_ip,path,method,status) VALUES(?,?,?,?,?,?)",
                [(batch["id"], e["offset_ms"], e["source_ip"], e["path"], e["method"], e["status"]) for e in events])
        return dup["id"] if dup else None

    def get_batch(self, bid):
        with self.db.read() as c:
            r = c.execute("SELECT b.*, u.username AS submitted_by_name FROM traffic_batches b "
                          "JOIN users u ON u.id=b.submitted_by WHERE b.id=?", (bid,)).fetchone()
        return dict(r) if r else None

    def list_batches(self, limit, offset):
        with self.db.read() as c:
            rows = c.execute("SELECT id,scenario_label,event_count,duration_ms,source,created_at FROM traffic_batches "
                             "ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        return [dict(r) for r in rows]

    def get_events(self, bid, limit=None, offset=0):
        sql = "SELECT offset_ms,source_ip,path,method,status FROM traffic_events WHERE batch_id=? ORDER BY offset_ms,id"
        params = [bid]
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params += [limit, offset]
        with self.db.read() as c:
            return [dict(r) for r in c.execute(sql, params).fetchall()]

    # ---- results / alerts
    def insert_result(self, r: dict):
        with self.db.tx() as c:
            c.execute(
                "INSERT INTO analysis_results(id,batch_id,status,classification,severity,confidence,recommended_action,"
                "rules_json,reasons_json,metrics_json,engine_name,engine_version,config_version,config_json,latency_ms,"
                "created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (r["id"], r["batch_id"], r["status"], r["classification"], r["severity"], r["confidence"],
                 r["recommended_action"], json.dumps(r["rules"]), json.dumps(r["reasons"]), json.dumps(r["metrics"]),
                 r["engine_name"], r["engine_version"], r["config_version"], json.dumps(r["config"], sort_keys=True),
                 r["latency_ms"], r["created_by"], r["created_at"]))

    @staticmethod
    def _result(r):
        d = dict(r)
        return {
            "id": d["id"], "batch_id": d["batch_id"], "status": d["status"], "classification": d["classification"],
            "severity": d["severity"], "confidence": d["confidence"], "recommended_action": d["recommended_action"],
            "rules": json.loads(d["rules_json"]), "reasons": json.loads(d["reasons_json"]),
            "metrics": json.loads(d["metrics_json"]),
            "engine": {"name": d["engine_name"], "version": d["engine_version"]},
            "config_version": d["config_version"], "config": json.loads(d["config_json"]),
            "latency_ms": d["latency_ms"], "created_by": d["created_by"], "created_at": d["created_at"],
            "scenario_label": d.get("scenario_label"),
        }

    def get_result(self, rid):
        with self.db.read() as c:
            r = c.execute("SELECT a.*, b.scenario_label FROM analysis_results a JOIN traffic_batches b ON b.id=a.batch_id "
                          "WHERE a.id=?", (rid,)).fetchone()
        return self._result(r) if r else None

    def list_results(self, severity=None, classification=None, batch_id=None, limit=50, offset=0):
        sql = ("SELECT a.*, b.scenario_label FROM analysis_results a JOIN traffic_batches b ON b.id=a.batch_id WHERE 1=1")
        params = []
        for col, val in (("a.severity", severity), ("a.classification", classification), ("a.batch_id", batch_id)):
            if val:
                sql += f" AND {col}=?"  # fixed column names only
                params.append(val)
        sql += " ORDER BY a.created_at DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with self.db.read() as c:
            rows = c.execute(sql, params).fetchall()
        return [self._result(r) for r in rows]

    def insert_alert(self, result_id, severity, message):
        aid = new_id()
        with self.db.tx() as c:
            c.execute("INSERT INTO alerts(id,result_id,severity,message,created_at) VALUES(?,?,?,?,?)",
                      (aid, result_id, severity, message, now_iso()))
        return aid

    def list_alerts(self, status=None, limit=50, offset=0):
        sql, params = "SELECT * FROM alerts WHERE 1=1", []
        if status:
            sql += " AND status=?"
            params.append(status)
        sql += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with self.db.read() as c:
            return [dict(r) for r in c.execute(sql, params).fetchall()]

    def get_alert(self, aid):
        with self.db.read() as c:
            r = c.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
        return dict(r) if r else None

    def ack_alert(self, aid, user_id):
        with self.db.tx() as c:
            c.execute("UPDATE alerts SET status='acknowledged', acknowledged_by=?, acknowledged_at=? WHERE id=?",
                      (user_id, now_iso(), aid))
