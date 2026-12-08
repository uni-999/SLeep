import logging
import os
from typing import Annotated

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import ValidationError
from sqlalchemy import text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from .agent import (
    BodyTooLarge,
    MalformedBody,
    UnsupportedEncoding,
    hash_token,
    is_json_media_type,
    is_well_formed_token,
    read_limited_body,
    snapshot_content_hash,
)
from .database import get_session
from .models import (
    MAX_SNAPSHOT_BYTES,
    CveFinding,
    CvePage,
    Device,
    EventType,
    InventorySnapshot,
    KnowledgeBaseStatus,
    ProbeJob,
    ProbeRequest,
    SecurityEvent,
    Severity,
    SnapshotOutcome,
    SnapshotReceipt,
)
from .repository import AgentIdentity, SqlRepository


logger = logging.getLogger(__name__)

app = FastAPI(
    title="SLeep API",
    version="0.1.0",
    description="Tenant-scoped API for devices, CVE findings, events, and safe probes.",
    root_path=os.getenv("SLEEP_ROOT_PATH", ""),
)


def organization_id(x_organization_id: Annotated[str, Header()]) -> str:
    if not x_organization_id.strip():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Organization header is empty")
    return x_organization_id


OrganizationId = Annotated[str, Depends(organization_id)]
DatabaseSession = Annotated[Session, Depends(get_session)]


def get_repository(session: DatabaseSession) -> SqlRepository:
    return SqlRepository(session)


Repository = Annotated[SqlRepository, Depends(get_repository)]


def require_device(repository: SqlRepository, org_id: str, device_id: str) -> Device:
    device = repository.get_device(org_id, device_id)
    if device is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found")
    return device


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/ready")
def readiness(session: DatabaseSession) -> dict[str, str]:
    """The API is ready when the database answers.

    While PostgreSQL is starting, recovering, or restarting, answer 503 with a
    one-line log entry: the container healthcheck polls this endpoint every
    few seconds, and a traceback per poll would bury the real logs.
    """
    try:
        session.execute(text("SELECT 1"))
    except OperationalError as error:
        logger.warning("Not ready: the database is unavailable: %s", str(error.orig or error).splitlines()[0])
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Database is not available") from None
    return {"status": "ready"}


@app.get("/v1/devices", response_model=list[Device])
def list_devices(org_id: OrganizationId, repository: Repository) -> list[Device]:
    return repository.list_devices(org_id)


@app.get("/v1/devices/{device_id}", response_model=Device)
def get_device(device_id: str, org_id: OrganizationId, repository: Repository) -> Device:
    return require_device(repository, org_id, device_id)


@app.get("/v1/devices/{device_id}/cves", response_model=CvePage)
def list_cves(
    device_id: str,
    org_id: OrganizationId,
    repository: Repository,
    severity: Annotated[Severity | None, Query()] = None,
    kev: Annotated[bool | None, Query(description="Only findings in (true) or not in (false) CISA KEV")] = None,
    has_fix: Annotated[bool | None, Query(description="Only findings with (true) or without (false) a fixed version")] = None,
    include_resolved: Annotated[bool, Query(description="Also list findings that no longer apply")] = False,
    q: Annotated[str | None, Query(max_length=100, description="Substring of the CVE id, component or title")] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> CvePage:
    """The device's findings, highest priority first (active ones before resolved ones)."""
    require_device(repository, org_id, device_id)
    return repository.list_cves(
        org_id,
        device_id,
        severity=severity,
        kev=kev,
        has_fix=has_fix,
        include_resolved=include_resolved,
        query=q,
        limit=limit,
        offset=offset,
    )


@app.get("/v1/devices/{device_id}/cves/{cve_id}", response_model=CveFinding)
def get_cve(device_id: str, cve_id: str, org_id: OrganizationId, repository: Repository) -> CveFinding:
    """One finding with its evidence, active or resolved."""
    require_device(repository, org_id, device_id)
    finding = repository.get_cve(org_id, device_id, cve_id, include_resolved=True)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="CVE finding not found")
    return finding


@app.get("/v1/knowledge-base/status", response_model=KnowledgeBaseStatus)
def knowledge_base_status(repository: Repository) -> KnowledgeBaseStatus:
    """When each knowledge-base source last updated. Global reference data, no tenant."""
    return repository.knowledge_base_status()


@app.get("/v1/devices/{device_id}/events", response_model=list[SecurityEvent])
def list_events(
    device_id: str,
    org_id: OrganizationId,
    repository: Repository,
    event_type: Annotated[EventType | None, Query()] = None,
) -> list[SecurityEvent]:
    require_device(repository, org_id, device_id)
    return repository.list_events(org_id, device_id, event_type)


@app.post(
    "/v1/devices/{device_id}/cves/{cve_id}/probes",
    response_model=ProbeJob,
    status_code=status.HTTP_202_ACCEPTED,
)
def queue_probe(
    device_id: str,
    cve_id: str,
    request: ProbeRequest,
    org_id: OrganizationId,
    repository: Repository,
) -> ProbeJob:
    require_device(repository, org_id, device_id)
    if repository.get_cve(org_id, device_id, cve_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="CVE finding not found")
    return repository.queue_probe(org_id, device_id, cve_id, request.probe)


# Agent API. Caddy exposes exactly this path without basic_auth
# (deploy/Caddyfile): the device token is the only credential here, and the
# organization comes from the token, never from X-Organization-ID.

bearer = HTTPBearer(auto_error=False, description="Device token: `slp_` + 43 base64url characters")


def unauthorized() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or missing agent token",
        headers={"WWW-Authenticate": "Bearer"},
    )


def agent_identity(
    repository: Repository,
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> AgentIdentity:
    if credentials is None or not is_well_formed_token(credentials.credentials):
        raise unauthorized()
    identity = repository.authenticate_agent(hash_token(credentials.credentials))
    if identity is None:
        raise unauthorized()
    return identity


Agent = Annotated[AgentIdentity, Depends(agent_identity)]

_SNAPSHOT_SCHEMA_REF = "#/components/schemas/InventorySnapshot"
# A snapshot with 20 000 broken packages has 80 000 errors; the answer lists the
# first ones and the total, and never echoes the submitted values.
MAX_REPORTED_ERRORS = 100


@app.post(
    "/v1/agent/snapshots",
    response_model=SnapshotReceipt,
    status_code=status.HTTP_202_ACCEPTED,
    summary="Receive an inventory snapshot from a device agent",
    responses={
        200: {"model": SnapshotReceipt, "description": "Same content as the latest snapshot: only last_seen_at changed"},
        400: {"description": "The gzip body is malformed or truncated"},
        401: {"description": "No token, or the token is unknown or revoked"},
        413: {"description": f"The body is larger than {MAX_SNAPSHOT_BYTES} bytes (before or after gunzip)"},
        415: {"description": "Not application/json, or a Content-Encoding other than gzip"},
        422: {
            "description": (
                f"The body does not match the snapshot schema: the first {MAX_REPORTED_ERRORS} errors"
                " in `detail` and their total in `error_count`"
            ),
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/HTTPValidationError"}}},
        },
    },
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": {"$ref": _SNAPSHOT_SCHEMA_REF}}},
        }
    },
)
async def receive_snapshot(
    request: Request,
    response: Response,
    agent: Agent,
    repository: Repository,
) -> SnapshotReceipt | JSONResponse:
    """Store the snapshot and answer at once; matching runs in the matcher.

    The body is read here rather than declared as a parameter, so the token is
    checked before any of it is read and the size limit holds for gzip bodies.
    Only the read is asynchronous: parsing and the database work run in the
    thread pool, so a large snapshot or a waiting row lock does not stall the
    event loop for every other request.
    """
    if not is_json_media_type(request.headers.get("content-type")):
        raise HTTPException(status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="Expected application/json")
    declared_length = request.headers.get("content-length", "")
    if declared_length.isdigit() and int(declared_length) > MAX_SNAPSHOT_BYTES:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Snapshot is too large")
    try:
        body = await read_limited_body(request.stream(), request.headers.get("content-encoding"))
    except BodyTooLarge:
        raise HTTPException(status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail="Snapshot is too large") from None
    except UnsupportedEncoding:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, detail="Only gzip Content-Encoding is supported"
        ) from None
    except MalformedBody as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from None

    try:
        outcome = await run_in_threadpool(store_snapshot, repository, agent, body)
    except ValidationError as error:
        return invalid_snapshot(error)
    if outcome is None:
        raise unauthorized()
    if outcome is SnapshotOutcome.UNCHANGED:
        response.status_code = status.HTTP_200_OK
    return SnapshotReceipt(snapshot=outcome)


def store_snapshot(repository: SqlRepository, agent: AgentIdentity, body: bytes) -> SnapshotOutcome | None:
    snapshot = InventorySnapshot.model_validate_json(body)
    return repository.ingest_snapshot(agent, snapshot, snapshot_content_hash(snapshot))


def invalid_snapshot(error: ValidationError) -> JSONResponse:
    errors = error.errors(include_url=False, include_context=False, include_input=False)
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
        content={"detail": errors[:MAX_REPORTED_ERRORS], "error_count": len(errors)},
    )


def custom_openapi() -> dict[str, object]:
    """Add the snapshot schema, which the route above parses by hand."""
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(title=app.title, version=app.version, description=app.description, routes=app.routes)
    snapshot_schema = InventorySnapshot.model_json_schema(ref_template="#/components/schemas/{model}")
    components = schema.setdefault("components", {}).setdefault("schemas", {})
    components.update(snapshot_schema.pop("$defs", {}))
    components["InventorySnapshot"] = snapshot_schema
    app.openapi_schema = schema
    return schema


app.openapi = custom_openapi  # type: ignore[method-assign]
