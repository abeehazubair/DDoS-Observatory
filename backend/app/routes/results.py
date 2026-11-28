import csv
import io
import json

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse, Response

from ..deps import client_ip, ctx, limit, require
from ..errors import bad_request, not_found

router = APIRouter(prefix="/api", tags=["results"])
OPS = ("admin", "operator")
SEVERITIES = {"none", "low", "medium", "high", "critical"}
CLASSES = {"normal", "suspicious", "attack"}


def public_view(r):
    """Restricted viewer sees the verdict only: no rules, metrics, config or user ids."""
    return {k: r[k] for k in ("id", "classification", "severity", "recommended_action", "created_at")}


def _check(val, allowed, name):
    if val and val not in allowed:
        raise bad_request("VALIDATION_ERROR", f"Invalid {name}.")


@router.get("/results")
def list_results(request: Request, severity: str | None = None, classification: str | None = None,
                 batch_id: str | None = Query(None, max_length=64), limit_: int = Query(50, alias="limit", ge=1, le=200),
                 offset: int = Query(0, ge=0), user=Depends(require("admin", "operator", "viewer"))):
    _check(severity, SEVERITIES, "severity")
    _check(classification, CLASSES, "classification")
    items = ctx(request).repo.list_results(severity, classification, batch_id, limit_, offset)
    if user["role"] == "viewer":
        items = [public_view(r) for r in items]
    return {"items": items}


@router.get("/results/{result_id}")
def get_result(result_id: str, request: Request, user=Depends(require("admin", "operator", "viewer"))):
    r = ctx(request).repo.get_result(result_id)
    if not r:
        raise not_found("Result")
    return public_view(r) if user["role"] == "viewer" else r


@router.get("/alerts")
def list_alerts(request: Request, status: str | None = None, limit_: int = Query(50, alias="limit", ge=1, le=200),
                offset: int = Query(0, ge=0), user=Depends(require(*OPS))):
    _check(status, {"open", "acknowledged"}, "status")
    return {"items": ctx(request).repo.list_alerts(status, limit_, offset)}


@router.post("/alerts/{alert_id}/ack")
def ack_alert(alert_id: str, request: Request, user=Depends(require(*OPS))):
    c = ctx(request)
    if not c.repo.get_alert(alert_id):
        raise not_found("Alert")
    c.repo.ack_alert(alert_id, user["id"])
    c.audit.record("alert.acknowledge", "success", actor=user, ip=client_ip(request), target=alert_id)
    return c.repo.get_alert(alert_id)


def _csv_safe(v):
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s  # block spreadsheet formula injection


@router.get("/reports/export")
def export(request: Request, format: str = Query("json"), batch_id: str | None = Query(None, max_length=64),
           user=Depends(require(*OPS)), _=Depends(limit("export"))):
    if format not in ("json", "csv"):
        raise bad_request("VALIDATION_ERROR", "format must be json or csv.")
    c = ctx(request)
    rows = []
    for r in c.repo.list_results(batch_id=batch_id, limit=200):
        rows.append({
            "result_id": r["id"], "scenario_label": r["scenario_label"], "created_at": r["created_at"],
            "classification": r["classification"], "severity": r["severity"], "confidence": r["confidence"],
            "recommended_action": r["recommended_action"],
            "rules_triggered": ";".join(x["name"] for x in r["rules"] if x["triggered"]),
            "reasons": " | ".join(r["reasons"]), "peak_rps": r["metrics"].get("peak_rps"),
            "detection_delay_ms": r["metrics"].get("detection_delay_ms"), "latency_ms": r["latency_ms"],
            "engine": f"{r['engine']['name']}@{r['engine']['version']}", "config_version": r["config_version"],
        })
    c.audit.record("report.export", "success", actor=user, ip=client_ip(request),
                   detail={"format": format, "rows": len(rows), "batch_id": batch_id})
    if format == "json":
        return JSONResponse({"rows": rows}, headers={"Content-Disposition": 'attachment; filename="report.json"'})
    buf = io.StringIO()
    cols = list(rows[0].keys()) if rows else ["result_id"]
    w = csv.writer(buf)
    w.writerow(cols)
    for row in rows:
        w.writerow([_csv_safe(row[k]) for k in cols])
    return Response(buf.getvalue(), media_type="text/csv", headers={"Content-Disposition": 'attachment; filename="report.csv"'})
