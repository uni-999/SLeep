import logging
import os
from typing import Annotated

from fastapi import Cookie, Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.concurrency import run_in_threadpool
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import ValidationError
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session

from . import auth
from .admin import AdminError, create_device, issue_token, revoke_tokens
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
from .db_models import OrganizationRecord, UserRecord
from .models import (
    MAX_SNAPSHOT_BYTES,
    Account,
    AccountUpdate,
    AgentTokenIssued,
    CveFinding,
    CvePage,
    Device,
    DeviceCreate,
    LoginRequest,
    Organization,
    OrganizationUser,
    PasswordChange,
    SessionInfo,
    UserRole,
    UserUpdate,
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


DatabaseSession = Annotated[Session, Depends(get_session)]


def get_repository(session: DatabaseSession) -> SqlRepository:
    return SqlRepository(session)


Repository = Annotated[SqlRepository, Depends(get_repository)]


# Analyst authentication (CLAUDE.md, invariant 2). The session cookie is the
# only credential: the organization and the role come from the session, and
# X-Organization-ID is ignored. Requests that change something must also
# carry CSRF_HEADER: a cross-site form or script cannot set a custom header
# without a CORS preflight, which this API never grants.

CSRF_HEADER = "X-SLeep-CSRF"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
# Off only for local runs over plain http where the browser drops Secure cookies.
SECURE_COOKIE = os.getenv("SLEEP_SESSION_COOKIE_SECURE", "true").strip().lower() not in {"0", "false", "no"}


def not_signed_in() -> HTTPException:
    return HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not signed in")


def require_csrf_header(request: Request) -> None:
    if request.method not in SAFE_METHODS and request.headers.get(CSRF_HEADER) != "1":
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Missing {CSRF_HEADER} header")


# The cookie parameter takes its name from auth.SESSION_COOKIE, so the name
# the API sets and the name it reads cannot drift apart.
SessionCookie = Annotated[str | None, Cookie(alias=auth.SESSION_COOKIE, include_in_schema=False)]


def current_principal(
    request: Request,
    session: DatabaseSession,
    session_token: SessionCookie = None,
) -> auth.Principal:
    if not session_token:
        raise not_signed_in()
    principal = auth.authenticate_session(session, session_token)
    if principal is None:
        raise not_signed_in()
    require_csrf_header(request)
    return principal


CurrentPrincipal = Annotated[auth.Principal, Depends(current_principal)]


def organization_id(principal: CurrentPrincipal) -> str:
    return principal.organization_id


OrganizationId = Annotated[str, Depends(organization_id)]


def admin_principal(principal: CurrentPrincipal) -> auth.Principal:
    if not principal.is_admin:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required")
    return principal


AdminPrincipal = Annotated[auth.Principal, Depends(admin_principal)]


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
def knowledge_base_status(_principal: CurrentPrincipal, repository: Repository) -> KnowledgeBaseStatus:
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


# Sign-in and the account of the signed-in user.


def set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        auth.SESSION_COOKIE,
        token,
        max_age=int(auth.SESSION_MAX_AGE.total_seconds()),
        path="/",
        secure=SECURE_COOKIE,
        httponly=True,
        samesite="strict",
    )


def clear_session_cookie(response: Response) -> None:
    response.delete_cookie(auth.SESSION_COOKIE, path="/", secure=SECURE_COOKIE, httponly=True, samesite="strict")


def client_address(request: Request) -> str:
    """The browser's address as Caddy reports it (informational only)."""
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[-1].strip()
    return request.client.host if request.client else ""


def to_account(session: Session, user: UserRecord) -> Account:
    organization = session.get(OrganizationRecord, user.organization_id)
    assert organization is not None
    return Account(
        id=user.public_id,
        email=user.email,
        display_name=user.display_name,
        role=UserRole(user.role),
        organization=Organization(id=organization.id, name=organization.name),
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


def to_organization_user(user: UserRecord) -> OrganizationUser:
    locked_until = auth.aware(user.locked_until) if user.locked_until else None
    return OrganizationUser(
        id=user.public_id,
        email=user.email,
        display_name=user.display_name,
        role=UserRole(user.role),
        active=user.disabled_at is None,
        locked_until=locked_until if locked_until and locked_until > auth.now_utc() else None,
        has_password=user.password_hash is not None,
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


def require_user(session: Session, principal: auth.Principal) -> UserRecord:
    user = session.get(UserRecord, principal.user_id)
    if user is None:
        raise not_signed_in()
    return user


@app.post(
    "/v1/auth/login",
    response_model=Account,
    responses={
        401: {"description": "Wrong e-mail or password, or the account is deactivated or locked"},
        403: {"description": f"No {CSRF_HEADER} header"},
        429: {"description": "Too many failed sign-ins from this address: retry after Retry-After seconds"},
    },
)
def login(
    credentials: LoginRequest,
    request: Request,
    response: Response,
    session: DatabaseSession,
    session_token: SessionCookie = None,
) -> Account:
    """Check the e-mail and password and set the session cookie.

    A session this browser already had ends, so signing in again (or as
    someone else) does not leave it behind.
    """
    require_csrf_header(request)
    previous = auth.authenticate_session(session, session_token) if session_token else None
    try:
        user, token = auth.sign_in(
            session,
            credentials.email,
            credentials.password,
            user_agent=request.headers.get("user-agent", ""),
            ip_address=client_address(request),
        )
    except auth.AddressThrottled as error:
        retry_after = max(1, int(error.retry_after.total_seconds()))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed sign-ins",
            headers={"Retry-After": str(retry_after)},
        ) from None
    except auth.InvalidCredentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid e-mail or password") from None
    if previous is not None:
        auth.end_session(session, previous.session_id)
    set_session_cookie(response, token)
    return to_account(session, user)


@app.post("/v1/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    request: Request,
    session: DatabaseSession,
    session_token: SessionCookie = None,
) -> Response:
    """End the current session. Answers 204 even without one."""
    require_csrf_header(request)
    if session_token:
        principal = auth.authenticate_session(session, session_token)
        if principal is not None:
            auth.end_session(session, principal.session_id)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    clear_session_cookie(response)
    return response


@app.get("/v1/account", response_model=Account)
def get_account(principal: CurrentPrincipal, session: DatabaseSession) -> Account:
    return to_account(session, require_user(session, principal))


@app.patch("/v1/account", response_model=Account)
def update_account(change: AccountUpdate, principal: CurrentPrincipal, session: DatabaseSession) -> Account:
    user = require_user(session, principal)
    user.display_name = change.display_name
    session.commit()
    return to_account(session, user)


@app.post(
    "/v1/account/password",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={
        400: {"description": "The current password is wrong or the new one breaks the policy"},
        429: {"description": "Too many wrong passwords: the account is locked for a while"},
    },
)
def change_password(change: PasswordChange, principal: CurrentPrincipal, session: DatabaseSession) -> Response:
    """Change the password; every other session of the user ends.

    A wrong current password counts towards the sign-in lock, so a stolen
    session cannot guess the password without limit.
    """
    user = require_user(session, principal)
    try:
        correct = auth.check_current_password(session, user, change.current_password)
    except auth.AccountLocked as error:
        retry_after = max(1, int((error.until - auth.now_utc()).total_seconds()))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Слишком много неверных паролей. Попробуйте позже.",
            headers={"Retry-After": str(retry_after)},
        ) from None
    if not correct:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Текущий пароль неверен")
    try:
        auth.set_password(session, user, change.new_password, keep_session_id=principal.session_id)
    except auth.AuthError as error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(error)) from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/v1/account/sessions", response_model=list[SessionInfo])
def list_sessions(principal: CurrentPrincipal, session: DatabaseSession) -> list[SessionInfo]:
    """Active sessions of the signed-in user, most recently used first."""
    return [
        SessionInfo(
            id=record.public_id,
            current=record.id == principal.session_id,
            user_agent=record.user_agent,
            ip_address=record.ip_address,
            created_at=auth.aware(record.created_at),
            last_seen_at=auth.aware(record.last_seen_at),
            expires_at=auth.aware(record.expires_at),
        )
        for record in auth.active_sessions(session, principal)
    ]


@app.delete("/v1/account/sessions/{session_id}", status_code=status.HTTP_204_NO_CONTENT)
def end_account_session(session_id: str, principal: CurrentPrincipal, session: DatabaseSession) -> Response:
    """End one of the user's sessions; ending the current one signs out."""
    record = next((item for item in auth.active_sessions(session, principal) if item.public_id == session_id), None)
    if record is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    auth.end_session(session, record.id)
    response = Response(status_code=status.HTTP_204_NO_CONTENT)
    if record.id == principal.session_id:
        clear_session_cookie(response)
    return response


# Administration of the organization: devices, agent tokens and accounts.


@app.post(
    "/v1/devices",
    response_model=AgentTokenIssued,
    status_code=status.HTTP_201_CREATED,
    responses={409: {"description": "A device with this id already exists"}},
)
def register_device(request: DeviceCreate, principal: AdminPrincipal, session: DatabaseSession) -> AgentTokenIssued:
    """Register a device and issue its first agent token (shown once)."""
    try:
        token = create_device(
            session, principal.organization_id, request.id, name=request.name or None, role=request.role
        )
    except (AdminError, IntegrityError):
        session.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Device already exists") from None
    return AgentTokenIssued(device_id=request.id, token=token)


@app.post("/v1/devices/{device_id}/token", response_model=AgentTokenIssued)
def reissue_agent_token(device_id: str, principal: AdminPrincipal, session: DatabaseSession) -> AgentTokenIssued:
    """Issue a new agent token; the previous one stops working at once."""
    try:
        token = issue_token(session, principal.organization_id, device_id)
    except AdminError:
        session.rollback()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found") from None
    except IntegrityError:
        session.rollback()
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="A concurrent change conflicted") from None
    return AgentTokenIssued(device_id=device_id, token=token)


@app.delete("/v1/devices/{device_id}/token", status_code=status.HTTP_204_NO_CONTENT)
def revoke_agent_token(device_id: str, principal: AdminPrincipal, session: DatabaseSession) -> Response:
    try:
        revoke_tokens(session, principal.organization_id, device_id)
    except AdminError:
        session.rollback()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Device not found") from None
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/v1/users", response_model=list[OrganizationUser])
def list_users(principal: AdminPrincipal, session: DatabaseSession) -> list[OrganizationUser]:
    """Accounts of the organization. New ones are created by the admin CLI."""
    users = session.scalars(
        select(UserRecord)
        .where(UserRecord.organization_id == principal.organization_id)
        .order_by(UserRecord.display_name, UserRecord.email)
    ).all()
    return [to_organization_user(user) for user in users]


@app.patch(
    "/v1/users/{user_id}",
    response_model=OrganizationUser,
    responses={409: {"description": "Administrators cannot change their own role or deactivate themselves"}},
)
def update_user(user_id: str, change: UserUpdate, principal: AdminPrincipal, session: DatabaseSession) -> OrganizationUser:
    """Change a role or (de)activate an account; deactivation ends its sessions.

    An administrator cannot demote or deactivate themselves, so every
    organization keeps at least one active administrator.
    """
    user = session.scalar(
        select(UserRecord).where(
            UserRecord.organization_id == principal.organization_id,
            UserRecord.public_id == user_id,
        )
    )
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if user.id == principal.user_id and (
        (change.role is not None and change.role is not UserRole.ADMIN) or change.active is False
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Нельзя понизить или отключить собственную учётную запись",
        )
    if change.role is not None:
        user.role = change.role.value
    if change.active is not None:
        auth.set_disabled(session, user, not change.active)
    session.commit()
    return to_organization_user(user)


# Agent API. Caddy routes exactly this path apart from the analyst API
# (deploy/Caddyfile): the device token is the only credential here, and the
# organization comes from the token, never from a session or a header.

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
