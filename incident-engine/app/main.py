from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
import threading
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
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

from app.core.auth import AuthUser, create_access_token, get_current_user, get_password_hash, require_role, verify_password
from app.core.analyzer import _PIPELINE, compute_deep_analysis, process_and_score_incident
from app.core.enrichment import enrich_ip
from app.core.integrations import PROVIDER_CHECK, PROVIDER_SYNC
from app.core.remediation import block_ip, unblock_ip
from app.core.reporting import GENERATORS
from app.core.retraining import retrain_model
from app.core.suppression import evaluate_suppression
from app.core.grouping import find_or_create_group
from app.core.log_config import CorrelationIDMiddleware, setup_logging
from app.core.metrics import instrumentator
from app.core.mitigator import execute_mitigation
from app.core.notifications import dispatch_webhooks
from app.core.triage import evaluate_rules
from app.database import engine, get_db, init_db
from app.models import AlertChannel, BlockedIP, EnrichmentCache, ExternalIntegration, Incident, IncidentGroup, IncidentNote, NotificationWebhook, PlaybookArtifact, Report, SOCUser, SuppressionRule, TriageRule, UserPreferences
from app.schemas import (
    AlertChannelCreate,
    AlertChannelResponse,
    AnalysisResponse,
    BlockIPRequest,
    BlockIPResponse,
    BlockedIPEntry,
    DashboardStats,
    EnrichResponse,
    IncidentDetailResponse,
    IncidentGroupResponse,
    IncidentNoteCreate,
    IncidentNoteResponse,
    IncidentReport,
    IncidentRequest,
    IncidentUpdate,
    IntegrationCreate,
    IntegrationResponse,
    IntegrationSyncResponse,
    MitigationRequest,
    MitigationResponse,
    PreferencesResponse,
    PreferencesUpdate,
    ReportGenerateResponse,
    ReportResponse,
    SuppressionRuleCreate,
    SuppressionRuleResponse,
    TriageRuleCreate,
    TriageRuleResponse,
    RetrainResponse,
    UnblockRequest,
    UnblockResponse,
    UserCreate,
    UserResponse,
    UserUpdate,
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
    _seed_admin_user()
    yield
    logger.info("Shutting down — disposing database engine and flushing logs")
    engine.dispose()


def _seed_admin_user() -> None:
    from app.database import SessionLocal as _SessionLocal
    db = _SessionLocal()
    try:
        existing = db.query(SOCUser).filter(SOCUser.username == "admin").first()
        if not existing:
            admin_pass = os.getenv("ADMIN_PASSWORD", "admin")
            user = SOCUser(
                username="admin",
                password_hash=get_password_hash(admin_pass),
                role="admin",
            )
            db.add(user)
            db.commit()
            logger.info("Seeded default admin user")
    except Exception:
        logger.exception("Failed to seed admin user")
    finally:
        db.close()


app = FastAPI(title="incident-engine", version="0.12.0", lifespan=lifespan)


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
        "suppressed": i.suppressed or False,
        "suppression_reason": i.suppression_reason or "",
        "group_id": i.group_id,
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
def login(username: str = "analyst", password: str = "", db: Session = Depends(get_db)) -> dict:
    user = db.query(SOCUser).filter(SOCUser.username == username).first()
    if user:
        if not verify_password(password, user.password_hash):
            raise HTTPException(status_code=401, detail="Invalid credentials")
        role = user.role
    else:
        admin_user = os.getenv("ADMIN_USER", "analyst")
        admin_pass = os.getenv("ADMIN_PASSWORD", "")
        if username != admin_user or password != admin_pass:
            raise HTTPException(status_code=401, detail="Invalid credentials")
        role = "admin"
    token = create_access_token({"sub": username, "role": role})
    return {"access_token": token, "token_type": "bearer"}


# -- User Management ----------------------------------------------------------

@app.get("/api/v1/users", response_model=list[UserResponse])
def list_users(
    _user: AuthUser = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> list[SOCUser]:
    return db.query(SOCUser).order_by(SOCUser.created_at.desc()).all()


@app.post("/api/v1/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    user_in: UserCreate,
    _user: AuthUser = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> SOCUser:
    existing = db.query(SOCUser).filter(SOCUser.username == user_in.username).first()
    if existing:
        raise HTTPException(status_code=409, detail="Username already exists")
    db_user = SOCUser(
        username=user_in.username,
        password_hash=get_password_hash(user_in.password),
        role=user_in.role,
    )
    db.add(db_user)
    db.commit()
    db.refresh(db_user)
    return db_user


@app.patch("/api/v1/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    user_in: UserUpdate,
    _user: AuthUser = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> SOCUser:
    db_user = db.query(SOCUser).filter(SOCUser.id == user_id).first()
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
    if user_in.password:
        db_user.password_hash = get_password_hash(user_in.password)
    if user_in.role:
        db_user.role = user_in.role
    db.commit()
    db.refresh(db_user)
    return db_user


@app.delete("/api/v1/users/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_user(
    user_id: int,
    _user: AuthUser = Depends(require_role("admin")),
    db: Session = Depends(get_db),
) -> None:
    db_user = db.query(SOCUser).filter(SOCUser.id == user_id).first()
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")
    if db_user.username == "admin":
        raise HTTPException(status_code=400, detail="Cannot delete admin user")
    db.delete(db_user)
    db.commit()


# -- User Preferences ---------------------------------------------------------

@app.get("/api/v1/preferences", response_model=PreferencesResponse)
def get_preferences(
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    prefs = db.query(UserPreferences).filter(UserPreferences.username == _user.username).first()
    if not prefs:
        return {"username": _user.username, "preferences": {}}
    return {"username": prefs.username, "preferences": prefs.preferences}


@app.put("/api/v1/preferences", response_model=PreferencesResponse)
def update_preferences(
    prefs_in: PreferencesUpdate,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    db_prefs = db.query(UserPreferences).filter(UserPreferences.username == _user.username).first()
    if not db_prefs:
        db_prefs = UserPreferences(username=_user.username, preferences=prefs_in.preferences)
        db.add(db_prefs)
    else:
        db_prefs.preferences = prefs_in.preferences
    db.commit()
    db.refresh(db_prefs)
    return {"username": db_prefs.username, "preferences": db_prefs.preferences}


# -- Analyze -----------------------------------------------------------------

@app.post("/api/v1/analyze", response_model=AnalysisResponse)
@limiter.limit("30/minute")
def analyze(
    request: Request,
    incident_req: IncidentRequest,
    background_tasks: BackgroundTasks,
    _user: AuthUser = Depends(get_current_user),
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

    suppressed_flag, suppress_reason = evaluate_suppression({
        "ticket_id": incident_req.ticket_id,
        "source_ip": incident_req.source_ip,
        "destination_ip": incident_req.destination_ip,
        "alert_type": incident_req.alert_type,
        "risk_score": risk_score,
        "disposition": disposition,
    })
    if suppressed_flag:
        incident.suppressed = True
        incident.suppression_reason = suppress_reason
        db.commit()
        logger.info("Incident %s suppressed: %s", incident_req.ticket_id, suppress_reason)

    group_id = find_or_create_group(incident_req.source_ip, incident_req.alert_type)
    if group_id:
        incident.group_id = group_id
        db.commit()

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

    if risk_score >= 0.7:
        block_result = block_ip(
            ip=incident_req.source_ip,
            reason=f"Auto-block: {incident_req.alert_type} risk={risk_score:.4f}",
            duration_minutes=60,
            ticket_id=incident_req.ticket_id,
        )
        if block_result["status"] == "blocked":
            db_block = BlockedIP(
                ip_address=incident_req.source_ip,
                blocked_by="auto",
                block_source=block_result["results"][0]["backend"],
                ticket_id=incident_req.ticket_id,
                reason=f"Auto-block: {incident_req.alert_type} risk={risk_score:.4f}",
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=60),
            )
            db.add(db_block)
            db.commit()
            logger.info("Auto-blocked %s via %s", incident_req.source_ip, block_result["results"][0]["backend"])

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
    _user: AuthUser = Depends(get_current_user),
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
    _user: AuthUser = Depends(get_current_user),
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
        suppressed=incident.suppressed or False,
        suppression_reason=incident.suppression_reason or "",
        group_id=incident.group_id,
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
    _user: AuthUser = Depends(get_current_user),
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
    _user: AuthUser = Depends(get_current_user),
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
    _user: AuthUser = Depends(get_current_user),
) -> MitigationResponse:
    return execute_mitigation(mit_req)


# -- Alert Channels ----------------------------------------------------------

@app.post("/api/v1/alert-channels", response_model=AlertChannelResponse, status_code=status.HTTP_201_CREATED)
def create_alert_channel(
    ch: AlertChannelCreate,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AlertChannel:
    db_ch = AlertChannel(
        provider=ch.provider,
        label=ch.label,
        config=ch.config,
        events=ch.events,
        enabled=ch.enabled,
    )
    db.add(db_ch)
    db.commit()
    db.refresh(db_ch)
    return db_ch


@app.get("/api/v1/alert-channels", response_model=list[AlertChannelResponse])
def list_alert_channels(
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AlertChannel]:
    return db.query(AlertChannel).order_by(AlertChannel.created_at.desc()).all()


@app.patch("/api/v1/alert-channels/{channel_id}", response_model=AlertChannelResponse)
def update_alert_channel(
    channel_id: int,
    ch: AlertChannelCreate,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> AlertChannel:
    db_ch = db.query(AlertChannel).filter(AlertChannel.id == channel_id).first()
    if not db_ch:
        raise HTTPException(status_code=404, detail="Alert channel not found")
    db_ch.provider = ch.provider
    db_ch.label = ch.label
    db_ch.config = ch.config
    db_ch.events = ch.events
    db_ch.enabled = ch.enabled
    db.commit()
    db.refresh(db_ch)
    return db_ch


@app.delete("/api/v1/alert-channels/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_alert_channel(
    channel_id: int,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    db_ch = db.query(AlertChannel).filter(AlertChannel.id == channel_id).first()
    if not db_ch:
        raise HTTPException(status_code=404, detail="Alert channel not found")
    db.delete(db_ch)
    db.commit()


# -- External Integrations ----------------------------------------------------

@app.post("/api/v1/integrations", response_model=IntegrationResponse, status_code=status.HTTP_201_CREATED)
def create_integration(
    integ: IntegrationCreate,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ExternalIntegration:
    db_integ = ExternalIntegration(
        provider=integ.provider,
        label=integ.label,
        config=integ.config,
        enabled=integ.enabled,
    )
    db.add(db_integ)
    db.commit()
    db.refresh(db_integ)
    return db_integ


@app.get("/api/v1/integrations", response_model=list[IntegrationResponse])
def list_integrations(
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[ExternalIntegration]:
    return db.query(ExternalIntegration).order_by(ExternalIntegration.created_at.desc()).all()


@app.patch("/api/v1/integrations/{integ_id}", response_model=IntegrationResponse)
def update_integration(
    integ_id: int,
    integ: IntegrationCreate,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> ExternalIntegration:
    db_integ = db.query(ExternalIntegration).filter(ExternalIntegration.id == integ_id).first()
    if not db_integ:
        raise HTTPException(status_code=404, detail="Integration not found")
    db_integ.provider = integ.provider
    db_integ.label = integ.label
    db_integ.config = integ.config
    db_integ.enabled = integ.enabled
    db.commit()
    db.refresh(db_integ)
    return db_integ


@app.delete("/api/v1/integrations/{integ_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_integration(
    integ_id: int,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    db_integ = db.query(ExternalIntegration).filter(ExternalIntegration.id == integ_id).first()
    if not db_integ:
        raise HTTPException(status_code=404, detail="Integration not found")
    db.delete(db_integ)
    db.commit()


@app.get("/api/v1/integrations/{integ_id}/health")
def check_integration_health(
    integ_id: int,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    db_integ = db.query(ExternalIntegration).filter(ExternalIntegration.id == integ_id).first()
    if not db_integ:
        raise HTTPException(status_code=404, detail="Integration not found")
    checker = PROVIDER_CHECK.get(db_integ.provider)
    if not checker:
        return {"status": "unknown", "message": f"No health check for {db_integ.provider}"}
    ok, msg = checker(db_integ.config)
    status = "healthy" if ok else "unhealthy"
    db_integ.last_health = status
    db.commit()
    return {"status": status, "message": msg}


@app.post("/api/v1/integrations/{integ_id}/sync", response_model=IntegrationSyncResponse)
def sync_integration(
    integ_id: int,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    db_integ = db.query(ExternalIntegration).filter(ExternalIntegration.id == integ_id).first()
    if not db_integ:
        raise HTTPException(status_code=404, detail="Integration not found")
    syncer = PROVIDER_SYNC.get(db_integ.provider)
    if not syncer:
        return {"integration_id": integ_id, "provider": db_integ.provider, "status": "error", "alerts_fetched": 0, "message": f"No sync handler for {db_integ.provider}"}
    count, msg = syncer(db_integ.config)
    status = "ok" if count > 0 or "configured" not in msg else "skipped"
    db_integ.last_sync_at = datetime.now(timezone.utc)
    db.commit()
    return {"integration_id": integ_id, "provider": db_integ.provider, "status": status, "alerts_fetched": count, "message": msg}


# -- Webhooks ----------------------------------------------------------------

@app.post("/api/v1/webhooks", response_model=WebhookResponse, status_code=status.HTTP_201_CREATED)
def create_webhook(
    hook: WebhookCreate,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> NotificationWebhook:
    db_hook = NotificationWebhook(url=str(hook.url), events=hook.events, label=hook.label)
    db.add(db_hook)
    db.commit()
    db.refresh(db_hook)
    return db_hook


@app.get("/api/v1/webhooks", response_model=list[WebhookResponse])
def list_webhooks(
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[NotificationWebhook]:
    return db.query(NotificationWebhook).order_by(NotificationWebhook.created_at.desc()).all()


@app.delete("/api/v1/webhooks/{webhook_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_webhook(
    webhook_id: int,
    _user: AuthUser = Depends(get_current_user),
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
    _user: AuthUser = Depends(get_current_user),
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
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[TriageRule]:
    return db.query(TriageRule).order_by(TriageRule.created_at.desc()).all()


@app.patch("/api/v1/rules/{rule_id}", response_model=TriageRuleResponse)
def update_rule(
    rule_id: int,
    rule: TriageRuleCreate,
    _user: AuthUser = Depends(get_current_user),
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
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    db_rule = db.query(TriageRule).filter(TriageRule.id == rule_id).first()
    if not db_rule:
        raise HTTPException(status_code=404, detail="Rule not found")
    db.delete(db_rule)
    db.commit()


# -- Suppression Rules --------------------------------------------------------

@app.post("/api/v1/suppression-rules", response_model=SuppressionRuleResponse, status_code=status.HTTP_201_CREATED)
def create_suppression_rule(
    rule: SuppressionRuleCreate,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SuppressionRule:
    expires = None
    if rule.expires_at:
        try:
            expires = datetime.fromisoformat(rule.expires_at)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid datetime format for expires_at")

    db_rule = SuppressionRule(
        name=rule.name,
        conditions=rule.conditions,
        enabled=rule.enabled,
        expires_at=expires,
        reason=rule.reason,
    )
    db.add(db_rule)
    db.commit()
    db.refresh(db_rule)
    return db_rule


@app.get("/api/v1/suppression-rules", response_model=list[SuppressionRuleResponse])
def list_suppression_rules(
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[SuppressionRule]:
    return db.query(SuppressionRule).order_by(SuppressionRule.created_at.desc()).all()


@app.patch("/api/v1/suppression-rules/{rule_id}", response_model=SuppressionRuleResponse)
def update_suppression_rule(
    rule_id: int,
    rule: SuppressionRuleCreate,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> SuppressionRule:
    db_rule = db.query(SuppressionRule).filter(SuppressionRule.id == rule_id).first()
    if not db_rule:
        raise HTTPException(status_code=404, detail="Suppression rule not found")
    expires = None
    if rule.expires_at:
        try:
            expires = datetime.fromisoformat(rule.expires_at)
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid datetime format for expires_at")
    db_rule.name = rule.name
    db_rule.conditions = rule.conditions
    db_rule.enabled = rule.enabled
    db_rule.expires_at = expires
    db_rule.reason = rule.reason
    db.commit()
    db.refresh(db_rule)
    return db_rule


@app.delete("/api/v1/suppression-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_suppression_rule(
    rule_id: int,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    db_rule = db.query(SuppressionRule).filter(SuppressionRule.id == rule_id).first()
    if not db_rule:
        raise HTTPException(status_code=404, detail="Suppression rule not found")
    db.delete(db_rule)
    db.commit()


# -- Incident Groups ----------------------------------------------------------

@app.get("/api/v1/groups", response_model=list[IncidentGroupResponse])
def list_groups(
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    groups = db.query(IncidentGroup).order_by(IncidentGroup.created_at.desc()).all()
    result = []
    for g in groups:
        count = db.query(func.count(Incident.id)).filter(Incident.group_id == g.id).scalar() or 0
        result.append({
            "id": g.id,
            "name": g.name,
            "strategy": g.strategy,
            "time_window_minutes": g.time_window_minutes,
            "created_at": g.created_at,
            "incident_count": count,
        })
    return result


@app.get("/api/v1/groups/{group_id}/incidents", response_model=list[IncidentDetailResponse])
def list_group_incidents(
    group_id: int,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    incidents = (
        db.query(Incident)
        .filter(Incident.group_id == group_id)
        .order_by(Incident.created_at.desc())
        .all()
    )
    return [
        {
            "ticket_id": inc.ticket_id,
            "source_ip": inc.source_ip,
            "destination_ip": inc.destination_ip,
            "alert_type": inc.alert_type,
            "risk_score": round(inc.risk_score, 4),
            "disposition": inc.disposition,
            "status": inc.status,
            "assigned_team": inc.assigned_team or "",
            "priority": inc.priority or 0,
            "enrichment_data": inc.enrichment_data or {},
            "top_contributing_factors": inc.top_contributing_factors or {},
            "suppressed": inc.suppressed or False,
            "suppression_reason": inc.suppression_reason or "",
            "group_id": inc.group_id,
            "timestamp": inc.created_at,
            "notes": [
                {"id": n.id, "ticket_id": n.ticket_id, "content": n.content, "author": n.author, "created_at": n.created_at}
                for n in inc.notes
            ],
        }
        for inc in incidents
    ]


# -- Enrichment ---------------------------------------------------------------

@app.post("/api/v1/enrich/{ticket_id}", response_model=EnrichResponse)
def enrich_incident(
    ticket_id: str,
    _user: AuthUser = Depends(get_current_user),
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
    _user: AuthUser = Depends(get_current_user),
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
    _user: AuthUser = Depends(get_current_user),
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


# -- PDF Reports --------------------------------------------------------------


@app.post("/api/v1/reports/generate/{report_type}", response_model=ReportGenerateResponse)
def generate_report(
    report_type: str,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    generator = GENERATORS.get(report_type)
    if not generator:
        raise HTTPException(status_code=400, detail=f"Unknown report type '{report_type}'. Valid: {list(GENERATORS.keys())}")
    result = generator()
    db_report = Report(
        report_type=result["report_type"],
        title=result["title"],
        period_start=datetime.fromisoformat(result["period_start"]),
        period_end=datetime.fromisoformat(result["period_end"]),
        file_path=result["file_path"],
        stats=result["stats"],
    )
    db.add(db_report)
    db.commit()
    return result


@app.get("/api/v1/reports", response_model=list[ReportResponse])
def list_reports(
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[Report]:
    return db.query(Report).order_by(Report.created_at.desc()).all()


@app.get("/api/v1/reports/{report_id}/download")
def download_report(
    report_id: int,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    report = db.query(Report).filter(Report.id == report_id).first()
    if not report:
        raise HTTPException(status_code=404, detail="Report not found")
    filepath = Path(report.file_path)
    if not filepath.exists():
        raise HTTPException(status_code=404, detail="Report file not found on disk")
    from fastapi.responses import FileResponse
    return FileResponse(str(filepath), media_type="application/pdf", filename=filepath.name)


# -- Remediation (Block/Unblock IPs) ------------------------------------------


@app.post("/api/v1/remediate/block", response_model=BlockIPResponse)
def block_ip_endpoint(
    req: BlockIPRequest,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    result = block_ip(
        ip=req.ip_address,
        reason=req.reason,
        duration_minutes=req.duration_minutes,
        ticket_id=req.ticket_id,
    )
    if result["status"] == "blocked":
        success_results = [r for r in result["results"] if r["success"]]
        db_block = BlockedIP(
            ip_address=req.ip_address,
            blocked_by="manual",
            block_source=success_results[0]["backend"] if success_results else "unknown",
            ticket_id=req.ticket_id,
            reason=req.reason or "Manual block",
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=req.duration_minutes),
        )
        db.add(db_block)
        db.commit()

        logger.info("Manual block %s via %s", req.ip_address, success_results[0]["backend"] if success_results else "unknown")

    return {
        "status": result["status"],
        "ip_address": result["ip_address"],
        "block_source": result["results"][0]["backend"] if result["results"] else "unknown",
        "expires_at": result.get("expires_at"),
        "details": result["results"][0]["message"] if result["results"] else "No backends available",
    }


@app.post("/api/v1/remediate/unblock", response_model=UnblockResponse)
def unblock_ip_endpoint(
    req: UnblockRequest,
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict:
    result = unblock_ip(ip=req.ip_address)
    if result["status"] == "unblocked":
        db.query(BlockedIP).filter(
            BlockedIP.ip_address == req.ip_address,
            BlockedIP.unblocked_at.is_(None),
        ).update({"unblocked_at": datetime.now(timezone.utc)})
        db.commit()
        logger.info("Unblocked %s", req.ip_address)

    return {
        "status": result["status"],
        "ip_address": result["ip_address"],
        "details": result["results"][0]["message"] if result["results"] else "No backends available",
    }


@app.get("/api/v1/remediate/blocked", response_model=list[BlockedIPEntry])
def list_blocked_ips(
    _user: AuthUser = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[BlockedIP]:
    return db.query(BlockedIP).filter(BlockedIP.unblocked_at.is_(None)).order_by(BlockedIP.blocked_at.desc()).all()


# -- Model Retraining ---------------------------------------------------------

@app.post("/api/v1/admin/retrain", response_model=RetrainResponse)
@limiter.limit("1/minute")
def retrain_model_endpoint(
    request: Request,
    _user: AuthUser = Depends(require_role("admin")),
) -> RetrainResponse:
    logger.info("Model retraining requested by admin user %s", _user.username)
    result = retrain_model()
    logger.info("Model retraining completed with status=%s", result["status"])
    return RetrainResponse(**result)
