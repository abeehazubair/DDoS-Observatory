"""Append-only, hash-chained audit log. Secrets are redacted before storage."""
import hashlib
import json

from .security import new_id, now_iso

SENSITIVE_KEYS = {"password", "password_hash", "token", "secret", "authorization", "token_hash"}
GENESIS = "0" * 64


def redact(obj):
    if isinstance(obj, dict):
        return {k: ("[REDACTED]" if k.lower() in SENSITIVE_KEYS else redact(v)) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v) for v in obj]
    return obj


def _digest(prev: str, e: dict) -> str:
    body = json.dumps(
        [e["id"], e["ts"], e["actor_id"], e["actor_role"], e["action"], e["outcome"], e["target"], e["ip"], e["detail"]],
        separators=(",", ":"),
    )
    return hashlib.sha256((prev + body).encode()).hexdigest()


class AuditLog:
    def __init__(self, db):
        self.db = db

    def record(self, action, outcome, actor=None, target=None, ip=None, detail=None):
        e = {
            "id": new_id(),
            "ts": now_iso(),
            "actor_id": actor["id"] if actor else None,
            "actor_role": actor["role"] if actor else None,
            "action": action,
            "outcome": outcome,
            "target": (target or None) and str(target)[:200],
            "ip": ip,
            "detail": json.dumps(redact(detail or {}), sort_keys=True, default=str)[:4000],
        }
        with self.db.tx() as c:
            row = c.execute("SELECT hash FROM audit_events ORDER BY seq DESC LIMIT 1").fetchone()
            prev = row["hash"] if row else GENESIS
            h = _digest(prev, e)
            c.execute(
                "INSERT INTO audit_events(id,ts,actor_id,actor_role,action,outcome,target,ip,detail,prev_hash,hash)"
                " VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (e["id"], e["ts"], e["actor_id"], e["actor_role"], e["action"], e["outcome"], e["target"], e["ip"],
                 e["detail"], prev, h),
            )

    def list(self, action=None, outcome=None, actor_id=None, limit=100, offset=0):
        sql, params = "SELECT * FROM audit_events WHERE 1=1", []
        for col, val in (("action", action), ("outcome", outcome), ("actor_id", actor_id)):
            if val:
                sql += f" AND {col}=?"  # col comes from the fixed tuple above, never from the client
                params.append(val)
        sql += " ORDER BY seq DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with self.db.read() as c:
            rows = c.execute(sql, params).fetchall()
        out = []
        for r in rows:
            d = dict(r)
            d["detail"] = json.loads(d["detail"])
            out.append(d)
        return out

    def verify(self) -> dict:
        prev, count = GENESIS, 0
        with self.db.read() as c:
            for r in c.execute("SELECT * FROM audit_events ORDER BY seq"):
                e = dict(r)
                if e["prev_hash"] != prev or _digest(prev, e) != e["hash"]:
                    return {"valid": False, "checked": count, "first_bad_seq": e["seq"]}
                prev, count = e["hash"], count + 1
        return {"valid": True, "checked": count, "first_bad_seq": None}
