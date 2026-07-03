from fastapi import BackgroundTasks, FastAPI, status

from app.core.analyzer import compute_deep_analysis, process_and_score_incident
from app.core.mitigator import execute_mitigation
from app.schemas import AnalysisResponse, IncidentRequest, MitigationRequest, MitigationResponse

app = FastAPI(title="incident-engine", version="0.1.0")


@app.get("/health")
def healthcheck() -> dict[str, str]:
    """Lightweight health check. Returns 200 when the service is alive."""
    return {"status": "ok"}


@app.post("/api/v1/analyze", response_model=AnalysisResponse)
def analyze(request: IncidentRequest, background_tasks: BackgroundTasks) -> AnalysisResponse:
    """Analyze an incoming security incident.

    **Fast-path** (synchronous): Runs hybrid RF + IsolationForest
    classification and returns ``risk_score`` / ``is_threat`` immediately.

    **Background** (thread-pool): TreeSHAP explainability is dispatched
    after the response is sent, writing a deep-analysis markdown ticket
    to ``output_artifacts/deep_analysis_<ticket_id>.md``.
    """
    risk_score, disposition = process_and_score_incident(request.log_data)

    is_threat = risk_score >= 0.5
    recommended_action = "isolate_host" if is_threat else "manual_review"

    background_tasks.add_task(
        compute_deep_analysis,
        log_data=request.log_data,
        risk_score=risk_score,
        disposition=disposition,
        ticket_id=request.ticket_id,
    )

    return AnalysisResponse(
        ticket_id=request.ticket_id,
        risk_score=round(risk_score, 4),
        is_threat=is_threat,
        top_contributing_factors={},
        recommended_action=recommended_action,
    )


@app.post("/api/v1/mitigate", response_model=MitigationResponse, status_code=status.HTTP_202_ACCEPTED)
def mitigate(request: MitigationRequest) -> MitigationResponse:
    """Execute a mitigation action against a previously analyzed incident.

    The mitigation is accepted for asynchronous processing. Poll the
    incident status endpoint (future) to check completion.
    """
    return execute_mitigation(request)
