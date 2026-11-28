import csv
import hashlib
import io
import json
import time

from fastapi import APIRouter, Depends, File, Form, Query, Request, UploadFile
from pydantic import ValidationError

from .. import engine_adapter
from ..deps import client_ip, ctx, limit, require
from ..errors import AppError, bad_request, not_found
from ..schemas import LABEL_RE, TrafficEvent, TrafficSubmission
from ..security import new_id, now_iso

router = APIRouter(prefix="/api", tags=["traffic"])
OPS = ("admin", "operator")
CSV_COLUMNS = {"offset_ms", "source_ip", "path", "method", "status"}
CSV_TYPES = {"text/csv", "application/csv", "application/vnd.ms-excel", "text/plain"}


def _store(c, user, request, label, events: list[dict], source: str):
    canonical = json.dumps(events, sort_keys=True, separators=(",", ":"))
    batch = {
        "id": new_id(), "scenario_label": label, "event_count": len(events),
        "duration_ms": max(e["offset_ms"] for e in events),
        "payload_sha256": hashlib.sha256(canonical.encode()).hexdigest(),
        "source": source, "submitted_by": user["id"], "created_at": now_iso(),
    }
    dup = c.repo.insert_batch(batch, events)
    c.audit.record("traffic.submit", "success", actor=user, ip=client_ip(request), target=batch["id"],
                   detail={"events": len(events), "label": label, "source": source, "duplicate_of": dup})
    return {"batch_id": batch["id"], "event_count": len(events), "duration_ms": batch["duration_ms"],
            "payload_sha256": batch["payload_sha256"], "duplicate_of": dup}


@router.post("/traffic", status_code=201)
def submit(body: TrafficSubmission, request: Request, user=Depends(require(*OPS)), _=Depends(limit("submit"))):
    c = ctx(request)
    if len(body.events) > c.settings.max_events_per_batch:
        raise bad_request("BATCH_TOO_LARGE", f"At most {c.settings.max_events_per_batch} events per batch.")
    return _store(c, user, request, body.scenario_label, [e.model_dump() for e in body.events], "json")


@router.post("/traffic/import", status_code=201)
async def import_csv(request: Request, scenario_label: str = Form(...), file: UploadFile = File(...),
                     user=Depends(require(*OPS)), _=Depends(limit("submit"))):
    c = ctx(request)
    if not LABEL_RE.match(scenario_label):
        raise bad_request("VALIDATION_ERROR", "Invalid scenario_label.")
    if not (file.filename or "").lower().endswith(".csv") or (file.content_type or "").split(";")[0] not in CSV_TYPES:
        raise bad_request("UNSUPPORTED_FILE_TYPE", "Only .csv files are accepted.")
    raw = await file.read(c.settings.max_body_bytes + 1)
    if len(raw) > c.settings.max_body_bytes:
        raise AppError(413, "PAYLOAD_TOO_LARGE", "File too large.")
    if b"\x00" in raw:
        raise bad_request("MALFORMED_FILE", "File is not valid CSV text.")
    try:
        reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
        header = set(reader.fieldnames or [])
        if not {"offset_ms", "source_ip", "path", "method"} <= header or not header <= CSV_COLUMNS:
            raise bad_request("MALFORMED_FILE", "Header must be: offset_ms,source_ip,path,method[,status].")
        events = []
        for i, row in enumerate(reader, start=2):
            if len(events) >= c.settings.max_events_per_batch:
                raise bad_request("BATCH_TOO_LARGE", f"At most {c.settings.max_events_per_batch} rows.")
            if None in row or any(v is None for k, v in row.items() if k != "status"):
                raise bad_request("MALFORMED_FILE", f"Row {i} has the wrong number of columns.")
            row = {k: v for k, v in row.items() if v not in (None, "")}
            try:
                events.append(TrafficEvent(**row).model_dump())
            except (ValidationError, TypeError):
                raise bad_request("VALIDATION_ERROR", f"Row {i} failed validation.")
    except UnicodeDecodeError:
        raise bad_request("MALFORMED_FILE", "File must be UTF-8 text.")
    except csv.Error:
        raise bad_request("MALFORMED_FILE", "File is not valid CSV.")
    if not events:
        raise bad_request("MALFORMED_FILE", "File has no data rows.")
    return _store(c, user, request, scenario_label, events, "csv")


@router.get("/traffic")
def list_batches(request: Request, limit_: int = Query(50, alias="limit", ge=1, le=200), offset: int = Query(0, ge=0),
                 user=Depends(require(*OPS))):
    return {"items": ctx(request).repo.list_batches(limit_, offset)}


@router.get("/traffic/{batch_id}")
def get_batch(batch_id: str, request: Request, limit_: int = Query(200, alias="limit", ge=1, le=1000),
              offset: int = Query(0, ge=0), user=Depends(require(*OPS))):
    c = ctx(request)
    b = c.repo.get_batch(batch_id)
    if not b:
        raise not_found("Batch")
    b.pop("submitted_by", None)
    return {"batch": b, "events": c.repo.get_events(batch_id, limit_, offset)}


@router.post("/analysis/{batch_id}/run", status_code=201)
def run_analysis(batch_id: str, request: Request, user=Depends(require(*OPS)), _=Depends(limit("analysis"))):
    c = ctx(request)
    if not c.repo.get_batch(batch_id):
        raise not_found("Batch")
    events = c.repo.get_events(batch_id)
    cfg = c.repo.current_config()
    t0 = time.perf_counter()
    out = engine_adapter.analyze(events, cfg["params"])
    latency = round((time.perf_counter() - t0) * 1000, 3)
    result = {
        "id": new_id(), "batch_id": batch_id, "status": "completed", **out,
        "engine_name": engine_adapter.ENGINE_NAME, "engine_version": engine_adapter.ENGINE_VERSION,
        "config_version": cfg["version"], "config": cfg["params"], "latency_ms": latency,
        "created_by": user["id"], "created_at": now_iso(),
    }
    c.repo.insert_result(result)
    alert_id = None
    if result["severity"] in ("medium", "high", "critical"):
        alert_id = c.repo.insert_alert(result["id"], result["severity"], result["reasons"][0] if result["reasons"] else result["classification"])
    c.audit.record("analysis.run", "success", actor=user, ip=client_ip(request), target=result["id"],
                   detail={"batch_id": batch_id, "classification": result["classification"], "severity": result["severity"],
                           "rules_triggered": [r["name"] for r in result["rules"] if r["triggered"]],
                           "config_version": cfg["version"], "engine": f"{engine_adapter.ENGINE_NAME}@{engine_adapter.ENGINE_VERSION}"})
    return {**c.repo.get_result(result["id"]), "alert_id": alert_id}
