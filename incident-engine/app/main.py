from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
import threading
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request, WebSocket, status
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address
from sqlalchemy import func, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.auth import get_current_user, create_access_token
from app.core.analyzer import _PIPELINE, compute_deep_analysis, process_and_score_incident
from app.core.enrichment import enrich_ip
from app.core.log_config import CorrelationIDMiddleware, setup_logging
from app.core.metrics import instrumentator
from app.core.mitigator import execute_mitigation
from app.core.notifications import dispatch_webhooks
from app.core.triage import evaluate_rules
from app.database import engine, get_db, init_db
from app.models import EnrichmentCache, Incident, IncidentNote, NotificationWebhook, PlaybookArtifact, TriageRule
from app.schemas import (
    AnalysisResponse,
    DashboardStats,
    EnrichResponse,
    IncidentDetailResponse,
    IncidentNoteCreate,
    IncidentNoteResponse,
    IncidentReport,
    IncidentRequest,
    IncidentUpdate,
    MitigationRequest,
    MitigationResponse,
    TriageRuleCreate,
    TriageRuleResponse,
    WebhookCreate,
    WebhookResponse,
)

setup_logging()
logger = logging.getLogger(__name__)

init_db()

limiter = Limiter(key_func=get_remote_address, default_limits=["200/minute"])

_main_loop: asyncio.AbstractEventLoop | None = None
_connections: set[WebSocket] = set()
_connections_lock = threading.Lock()


async def _broadcast_alert(data: dict) -> None:
    with _connections_lock:
        for ws in list(_connections):
            try:
                await ws.send_json(data)
            except Exception:
                _connections.discard(ws)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global _main_loop
    _main_loop = asyncio.get_running_loop()
    _app.state.limiter = limiter
    instrumentator.expose(_app, include_in_schema=False)
    yield
    logger.info("Shutting down — disposing database engine and flushing logs")
    engine.dispose()


app = FastAPI(title="incident-engine", version="0.5.0", lifespan=lifespan)


@app.websocket("/ws/alerts")
async def alerts_websocket(websocket: WebSocket) -> None:
    await websocket.accept()
    with _connections_lock:
        _connections.add(websocket)
    try:
        while True:
            await websocket.receive_text()
    except Exception:
        pass
    finally:
        with _connections_lock:
            _connections.discard(websocket)

app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(SlowAPIMiddleware)
app.add_middleware(CorrelationIDMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://localhost:3000",
        "http://127.0.0.1:5173",
        "http://127.0.0.1:3000",
    ],
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["*"],
)

instrumentator.instrument(app)


def _signal_handler(signum: int, _frame) -> None:
    sig_name = signal.Signals(signum).name
    logger.info("Received %s — initiating graceful shutdown", sig_name)
    engine.dispose()
    sys.exit(0)


if threading.current_thread() is threading.main_thread():
    signal.signal(signal.SIGTERM, _signal_handler)
    if hasattr(signal, "SIGINT"):
        signal.signal(signal.SIGINT, _signal_handler)


_ARTIFACT_DIR = Path(__file__).resolve().parent / "output_artifacts"

INCIDENT_STATUSES = frozenset({"new", "investigating", "contained", "resolved", "false_positive"})


def _incident_to_dict(i: Incident) -> dict:
    return {
        "ticket_id": i.ticket_id,
        "source_ip": i.source_ip,
        "destination_ip": i.destination_ip,
        "alert_type": i.alert_type,
        "risk_score": round(i.risk_score, 4),
        "disposition": i.disposition,
        "status": i.status,
        "assigned_team": i.assigned_team or "",
        "priority": i.priority or 0,
        "top_contributing_factors": i.top_contributing_factors or {},
        "timestamp": i.created_at.isoformat() if i.created_at else None,
    }


# -- Health ------------------------------------------------------------------

@app.get("/health")
def healthcheck(db: Session = Depends(get_db)) -> dict:
    checks: dict[str, str] = {}

    try:
        db.execute(text("SELECT 1"))
        checks["database"] = "connected"
    except Exception:
        checks["database"] = "disconnected"

    try:
        assert _PIPELINE is not None
        checks["model"] = "loaded"
    except Exception:
        checks["model"] = "unavailable"

    try:
        _ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
        test_file = _ARTIFACT_DIR / ".health_check"
        test_file.write_text("ok")
        test_file.unlink()
        checks["artifact_dir"] = "writable"
    except Exception:
        checks["artifact_dir"] = "not_writable"

    all_ok = all(v == "connected" or v == "loaded" or v == "writable" for v in checks.values())
    return {"status": "ok" if all_ok else "degraded", **checks}


# -- Auth --------------------------------------------------------------------

@app.post("/api/v1/auth/token")
def login(username: str = "analyst", password: str = "") -> dict:
    from app.core.auth import verify_password
    admin_user = os.getenv("ADMIN_USER", "analyst")
    admin_pass = os.getenv("ADMIN_PASSWORD", "")
    if username != admin_user or not verify_password(password, admin_pass) if admin_pass else password != admin_pass:
        raise HTTPException(status_code=401, detail="Invalid credentials")
    token = create_access_token({"sub": username})
    return {"access_token": token, "token_type": "bearer"}


# -- Analyze -----------------------------------------------------------------

@app.post("/api/v1/analyze", response_model=AnalysisResponse)
@limiter.limit("30/minute")
def analyze(
    request: Request,
    incident_req: IncidentRequest,
    background_tasks: BackgroundTasks,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AnalysisResponse:
    risk_score, disposition = process_and_score_incident(incident_req.log_data)
    is_threat = risk_score >= 0.5
    recommended_action = "isolate_host" if is_threat else "manual_review"

    team, priority = evaluate_rules({
        "alert_type": incident_req.alert_type,
        "risk_score": risk_score,
        "disposition": disposition,
        "source_ip": incident_req.source_ip,
    })

    incident = Incident(
        ticket_id=incident_req.ticket_id,
        source_ip=incident_req.source_ip,
        destination_ip=incident_req.destination_ip,
        alert_type=incident_req.alert_type,
        risk_score=risk_score,
        disposition=disposition,
        top_contributing_factors={},
        assigned_team=team,
        priority=priority,
    )
    db.add(incident)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Ticket '{incident_req.ticket_id}' already exists",
        )
    db.refresh(incident)

    background_tasks.add_task(
        compute_deep_analysis,
        log_data=incident_req.log_data,
        risk_score=risk_score,
        disposition=disposition,
        ticket_id=incident_req.ticket_id,
        source_ip=incident_req.source_ip,
        destination_ip=incident_req.destination_ip,
        alert_type=incident_req.alert_type,
    )

    if _main_loop is not None:
        asyncio.run_coroutine_threadsafe(
            _broadcast_alert(_incident_to_dict(incident)),
            _main_loop,
        )

    if disposition in ("Threat", "Suspicious"):
        background_tasks.add_task(
            dispatch_webhooks,
            event="threat",
            incident={
                "ticket_id": incident.ticket_id,
                "source_ip": incident.source_ip,
                "destination_ip": incident.destination_ip,
                "alert_type": incident.alert_type,
                "risk_score": round(risk_score, 4),
                "disposition": disposition,
                "action": recommended_action,
            },
        )

    return AnalysisResponse(
        ticket_id=incident_req.ticket_id,
        risk_score=round(risk_score, 4),
        is_threat=is_threat,
        top_contributing_factors={},
        recommended_action=recommended_action,
    )


# -- Alerts ------------------------------------------------------------------

@app.get("/api/v1/alerts")
def list_alerts(
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
    limit: int = 80,
    offset: int = 0,
    cursor: int | None = None,
    disposition: str | None = None,
    alert_type: str | None = None,
    status: str | None = None,
) -> dict:
    query = db.query(Incident).order_by(Incident.id.desc())

    if cursor is not None:
        query = query.filter(Incident.id < cursor)
    if disposition:
        query = query.filter(Incident.disposition == disposition)
    if alert_type:
        query = query.filter(Incident.alert_type == alert_type)
    if status:
        if status not in INCIDENT_STATUSES:
            raise HTTPException(status_code=422, detail=f"Invalid status. Must be one of: {', '.join(sorted(INCIDENT_STATUSES))}")
        query = query.filter(Incident.status == status)

    incidents = query.offset(offset).limit(limit + 1).all()

    has_more = len(incidents) > limit
    if has_more:
        incidents = incidents[:limit]

    next_cursor = incidents[-1].id if incidents and has_more else None

    return {
        "incidents": [_incident_to_dict(i) for i in incidents],
        "next_cursor": next_cursor,
    }


# -- Incident Detail ---------------------------------------------------------

@app.get("/api/v1/incidents/{ticket_id}", response_model=IncidentDetailResponse)
def get_incident(
    ticket_id: str,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    incident = db.query(Incident).filter(Incident.ticket_id == ticket_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return IncidentDetailResponse(
        ticket_id=incident.ticket_id,
        source_ip=incident.source_ip,
        destination_ip=incident.destination_ip,
        alert_type=incident.alert_type,
        risk_score=round(incident.risk_score, 4),
        disposition=incident.disposition,
        status=incident.status,
        assigned_team=incident.assigned_team or "",
        priority=incident.priority or 0,
        enrichment_data=incident.enrichment_data or {},
        top_contributing_factors=incident.top_contributing_factors or {},
        timestamp=incident.created_at,
        notes=[
            IncidentNoteResponse(
                id=n.id,
                ticket_id=n.ticket_id,
                content=n.content,
                author=n.author,
                created_at=n.created_at,
            )
            for n in incident.notes
        ],
    )


@app.patch("/api/v1/incidents/{ticket_id}")
def update_incident(
    ticket_id: str,
    update: IncidentUpdate,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    incident = db.query(Incident).filter(Incident.ticket_id == ticket_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    if update.status is not None:
        if update.status not in INCIDENT_STATUSES:
            raise HTTPException(
                status_code=422,
                detail=f"Invalid status. Must be one of: {', '.join(sorted(INCIDENT_STATUSES))}",
            )
        incident.status = update.status

    if update.note is not None:
        note = IncidentNote(
            ticket_id=ticket_id,
            content=update.note.content,
            author=update.note.author,
        )
        db.add(note)

    db.commit()
    db.refresh(incident)

    if _main_loop is not None:
        asyncio.run_coroutine_threadsafe(
            _broadcast_alert(_incident_to_dict(incident)),
            _main_loop,
        )

    return _incident_to_dict(incident)


# -- Correlations ------------------------------------------------------------

@app.get("/api/v1/incidents/{ticket_id}/correlations")
def get_correlations(
    ticket_id: str,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    incident = db.query(Incident).filter(Incident.ticket_id == ticket_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    correlated = (
        db.query(Incident)
        .filter(
            Incident.source_ip == incident.source_ip,
            Incident.ticket_id != ticket_id,
        )
        .order_by(Incident.created_at.desc())
        .limit(20)
        .all()
    )

    return [_incident_to_dict(i) for i in correlated]


# -- Mitigate ----------------------------------------------------------------

@app.post("/api/v1/mitigate", response_model=MitigationResponse, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit("10/minute")
def mitigate(
    request: Request,
    mit_req: MitigationRequest,
    _user: str = Depends(get_current_user),
) -> MitigationResponse:
    return execute_mitigation(mit_req)


# -- Webhooks ----------------------------------------------------------------

@app.post("/api/v1/webhooks", response_model=WebhookResponse, status_code=status.HTTP_201_CREATED)
def create_webhook(
    hook: WebhookCreate,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NotificationWebhook:
    db_hook = NotificationWebhook(url=str(hook.url), events=hook.events, label=hook.label)
    db.add(db_hook)
    db.commit()
    db.refresh(db_hook)
    return db_hook


@app.get("/api/v1/webhooks", response_model=list[WebhookResponse])
def list_webhooks(
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[NotificationWebhook]:
    return db.query(NotificationWebhook).order_by(NotificationWebhook.created_at.desc()).all()


@app.delete("/api/v1/webhooks/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_webhook(
    webhook_id: int,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    hook = db.query(NotificationWebhook).filter(NotificationWebhook.id == webhook_id).first()
    if not hook:
        raise HTTPException(status_code=404, detail="Webhook not found")
    db.delete(hook)
    db.commit()


# -- Triage Rules -------------------------------------------------------------

@app.post("/api/v1/rules", response_model=TriageRuleResponse, status_code=status.HTTP_201_CREATED)
def create_rule(
    rule: TriageRuleCreate,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TriageRule:
    db_rule = TriageRule(
        name=rule.name,
        conditions=rule.conditions,
        assign_team=rule.assign_team,
        priority=rule.priority,
        enabled=rule.enabled,
    )
    db.add(db_rule)
    db.commit()
    db.refresh(db_rule)
    return db_rule


@app.get("/api/v1/rules", response_model=list[TriageRuleResponse])
def list_rules(
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[TriageRule]:
    return db.query(TriageRule).order_by(TriageRule.created_at.desc()).all()


@app.patch("/api/v1/rules/{rule_id}", response_model=TriageRuleResponse)
def update_rule(
    rule_id: int,
    rule: TriageRuleCreate,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> TriageRule:
    db_rule = db.query(TriageRule).filter(TriageRule.id == rule_id).first()
    if not db_rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db_rule.name = rule.name
    db_rule.conditions = rule.conditions
    db_rule.assign_team = rule.assign_team
    db_rule.priority = rule.priority
    db_rule.enabled = rule.enabled
    db.commit()
    db.refresh(db_rule)
    return db_rule


@app.delete("/api/v1/rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_rule(
    rule_id: int,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    db_rule = db.query(TriageRule).filter(TriageRule.id == rule_id).first()
    if not db_rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(db_rule)
    db.commit()


# -- Enrichment ---------------------------------------------------------------

@app.post("/api/v1/enrich/{ticket_id}", response_model=EnrichResponse)
def enrich_incident(
    ticket_id: str,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    incident = db.query(Incident).filter(Incident.ticket_id == ticket_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    result = enrich_ip(incident.source_ip)
    incident.enrichment_data = result
    db.commit()
    return {"ticket_id": ticket_id, "enrichment": result}


# -- Reports ------------------------------------------------------------------

@app.get("/api/v1/reports/summary", response_model=DashboardStats)
def dashboard_summary(
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    total = db.query(func.count(Incident.id)).scalar() or 0

    by_disp: dict[str, int] = {}
    for disp, cnt in db.query(Incident.disposition, func.count(Incident.id)).group_by(Incident.disposition).all():
        by_disp[disp or "Unknown"] = cnt

    by_status: dict[str, int] = {}
    for st, cnt in db.query(Incident.status, func.count(Incident.id)).group_by(Incident.status).all():
        by_status[st or "Unknown"] = cnt

    by_team: dict[str, int] = {}
    for team, cnt in db.query(Incident.assigned_team, func.count(Incident.id)).group_by(Incident.assigned_team).all():
        by_team[team or "unassigned"] = cnt

    latest = db.query(Incident.created_at).order_by(Incident.created_at.desc()).first()
    latest_ts = latest[0].isoformat() if latest and latest[0] else None

    from datetime import datetime, timedelta, timezone
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    recent = db.query(func.count(Incident.id)).filter(Incident.created_at >= cutoff).scalar() or 0

    return {
        "total_incidents": total,
        "by_disposition": by_disp,
        "by_status": by_status,
        "by_team": by_team,
        "recent_count": recent,
        "latest_timestamp": latest_ts,
    }


@app.get("/api/v1/reports/incidents/{ticket_id}", response_model=IncidentReport)
def incident_report(
    ticket_id: str,
    _user: str = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    incident = db.query(Incident).filter(Incident.ticket_id == ticket_id).first()
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")

    playbooks = []
    for a in incident.playbook_artifacts:
        playbooks.append({
            "file_name": a.file_name,
            "file_type": a.file_type,
            "playbook_type": a.playbook_type,
            "created_at": a.created_at.isoformat() if a.created_at else None,
        })

    return {
        "ticket_id": incident.ticket_id,
        "source_ip": incident.source_ip,
        "destination_ip": incident.destination_ip,
        "alert_type": incident.alert_type,
        "risk_score": round(incident.risk_score, 4),
        "disposition": incident.disposition,
        "status": incident.status,
        "assigned_team": incident.assigned_team or "",
        "priority": incident.priority or 0,
        "top_contributing_factors": incident.top_contributing_factors or {},
        "enrichment_data": incident.enrichment_data or {},
        "timestamp": incident.created_at.isoformat() if incident.created_at else None,
        "notes": [
            {"id": n.id, "ticket_id": n.ticket_id, "content": n.content, "author": n.author, "created_at": n.created_at}
            for n in incident.notes
        ],
        "playbooks": playbooks,
    }
