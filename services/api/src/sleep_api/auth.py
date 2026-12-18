"""Analyst accounts and browser sessions.

Analysts sign in with an e-mail and a password (argon2id). A successful
sign-in starts a session: the browser keeps a random token in an HttpOnly
cookie and the database keeps its SHA-256. Every analyst request takes its
organization and role from the session (CLAUDE.md, invariant 2), never from
a request header.

Accounts are created by the admin CLI (``python -m sleep_api.admin user``);
the API lets a user change their profile, password and sessions, and lets an
administrator manage the accounts and devices of their organization.

The functions here work on a SQLAlchemy session and commit their own
changes, so the API and the CLI share them.
"""

import hashlib
import os
import re
import secrets
import threading
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from sqlalchemy import delete, or_, select, update
from sqlalchemy.orm import Session

from .db_models import OrganizationRecord, UserRecord, UserSessionRecord


SESSION_COOKIE = "sleep_session"
SESSION_PREFIX = "sls_"
# 32 random bytes in unpadded base64url are 43 characters.
SESSION_PATTERN = re.compile(r"^sls_[A-Za-z0-9_-]{43}$")

# A session ends after this much inactivity, and in any case after the
# maximum age: a stolen cookie stops working without a sign-out.
SESSION_IDLE = timedelta(hours=float(os.getenv("SLEEP_SESSION_IDLE_HOURS", "12")))
SESSION_MAX_AGE = timedelta(days=float(os.getenv("SLEEP_SESSION_MAX_DAYS", "7")))
# last_seen_at is written at most this often, not on every request.
SESSION_TOUCH_EVERY = timedelta(minutes=1)

# After this many consecutive wrong passwords the account is locked for
# LOGIN_LOCK; a correct password resets the counter.
MAX_FAILED_LOGINS = 5
LOGIN_LOCK = timedelta(minutes=15)

# Failed sign-ins from one address in LOGIN_WINDOW before it is refused for
# a while: the per-account lock does not stop one password tried against many
# e-mails. Counted in memory: the API runs one uvicorn process.
MAX_FAILED_LOGINS_PER_ADDRESS = int(os.getenv("SLEEP_LOGIN_MAX_FAILURES_PER_ADDRESS", "20"))
LOGIN_WINDOW = timedelta(minutes=15)

# Revoked and expired sessions are kept this long for the account page and
# investigations, then deleted when the user signs in again.
SESSION_RETENTION = timedelta(days=30)

MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256

_hasher = PasswordHasher()
# Verified when the e-mail is unknown, so the answer takes as long as for a
# wrong password and does not reveal which e-mails exist.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))


class AuthError(Exception):
    """A request cannot be carried out; the message is for the user."""


class InvalidCredentials(AuthError):
    pass


class AccountLocked(AuthError):
    """Too many wrong passwords for the account.

    Sign-in answers it like wrong credentials, so a lock does not reveal
    that the e-mail exists; a signed-in user changing their password is told.
    """

    def __init__(self, until: datetime) -> None:
        super().__init__("Too many failed sign-ins")
        self.until = until


class AddressThrottled(AuthError):
    def __init__(self, retry_after: timedelta) -> None:
        super().__init__("Too many failed sign-ins from this address")
        self.retry_after = retry_after


class LoginThrottle:
    """Failed sign-ins per client address in a sliding window."""

    def __init__(self, limit: int = MAX_FAILED_LOGINS_PER_ADDRESS, window: timedelta = LOGIN_WINDOW) -> None:
        self.limit = limit
        self.window = window
        self._failures: dict[str, deque[datetime]] = {}
        self._lock = threading.Lock()

    def _recent(self, address: str, now: datetime) -> deque[datetime]:
        failures = self._failures.get(address, deque())
        while failures and now - failures[0] > self.window:
            failures.popleft()
        return failures

    def check(self, address: str, now: datetime | None = None) -> None:
        now = now or now_utc()
        with self._lock:
            failures = self._recent(address, now)
            if len(failures) >= self.limit:
                raise AddressThrottled(failures[0] + self.window - now)

    def record_failure(self, address: str, now: datetime | None = None) -> None:
        now = now or now_utc()
        with self._lock:
            failures = self._recent(address, now)
            failures.append(now)
            self._failures[address] = failures
            if len(self._failures) > 10_000:  # forget idle addresses
                for key in [key for key, value in self._failures.items() if not self._recent(key, now)]:
                    del self._failures[key]

    def reset(self) -> None:
        with self._lock:
            self._failures.clear()


login_throttle = LoginThrottle()


@dataclass(frozen=True)
class Principal:
    """Who sent an analyst request, as established by the session."""

    session_id: str
    session_public_id: str
    user_id: str
    user_public_id: str
    organization_id: str
    role: str

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


def now_utc() -> datetime:
    return datetime.now(UTC)


def aware(value: datetime) -> datetime:
    """SQLite returns naive UTC timestamps."""
    return value if value.tzinfo is not None else value.replace(tzinfo=UTC)


def normalize_email(email: str) -> str:
    return email.strip().lower()


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def check_password_policy(password: str, email: str = "") -> None:
    if len(password) < MIN_PASSWORD_LENGTH:
        raise AuthError(f"Пароль должен быть не короче {MIN_PASSWORD_LENGTH} символов")
    if len(password) > MAX_PASSWORD_LENGTH:
        raise AuthError(f"Пароль должен быть не длиннее {MAX_PASSWORD_LENGTH} символов")
    if email and password.strip().lower() == normalize_email(email):
        raise AuthError("Пароль не должен совпадать с e-mail")


def generate_password() -> str:
    """A random password for a new account or a reset, shown once."""
    return secrets.token_urlsafe(15)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerificationError, InvalidHashError):
        return False


def hash_session_token(token: str) -> str:
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def is_well_formed_session_token(token: str) -> bool:
    return SESSION_PATTERN.fullmatch(token) is not None


def new_user_public_id() -> str:
    return f"usr-{secrets.token_hex(5)}"


def new_session_public_id() -> str:
    return f"ses-{secrets.token_hex(6)}"


# Accounts ---------------------------------------------------------------------


def create_user(
    session: Session,
    organization_id: str,
    email: str,
    display_name: str,
    role: str = "analyst",
    password: str | None = None,
) -> UserRecord:
    """Create an account. Without a password the user cannot sign in yet."""
    email = normalize_email(email)
    if "@" not in email or len(email) > 320:
        raise AuthError(f"Некорректный e-mail: {email}")
    if role not in ("admin", "analyst"):
        raise AuthError(f"Неизвестная роль: {role}")
    if session.get(OrganizationRecord, organization_id) is None:
        raise AuthError(f"Organization {organization_id} does not exist")
    if find_user(session, email) is not None:
        raise AuthError(f"User {email} already exists")
    if password is not None:
        check_password_policy(password, email)
    user = UserRecord(
        public_id=new_user_public_id(),
        organization_id=organization_id,
        email=email,
        display_name=display_name.strip() or email,
        role=role,
        password_hash=hash_password(password) if password is not None else None,
    )
    session.add(user)
    session.commit()
    return user


def find_user(session: Session, email: str) -> UserRecord | None:
    return session.scalar(select(UserRecord).where(UserRecord.email == normalize_email(email)))


def set_password(session: Session, user: UserRecord, password: str, *, keep_session_id: str | None = None) -> None:
    """Set a new password, unlock the account and end its other sessions."""
    check_password_policy(password, user.email)
    user.password_hash = hash_password(password)
    user.failed_logins = 0
    user.locked_until = None
    revoke_user_sessions(session, user, except_session_id=keep_session_id)
    session.commit()


def set_disabled(session: Session, user: UserRecord, disabled: bool) -> None:
    """Deactivate or reactivate an account; deactivation ends its sessions."""
    if disabled and user.disabled_at is None:
        user.disabled_at = now_utc()
        revoke_user_sessions(session, user)
    elif not disabled:
        user.disabled_at = None
    session.commit()


def revoke_user_sessions(session: Session, user: UserRecord, *, except_session_id: str | None = None) -> int:
    statement = update(UserSessionRecord).where(
        UserSessionRecord.organization_id == user.organization_id,
        UserSessionRecord.user_id == user.id,
        UserSessionRecord.revoked_at.is_(None),
    )
    if except_session_id is not None:
        statement = statement.where(UserSessionRecord.id != except_session_id)
    result = session.execute(statement.values(revoked_at=now_utc()))
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


# Sign-in and sessions ---------------------------------------------------------


def sign_in(
    session: Session,
    email: str,
    password: str,
    *,
    user_agent: str = "",
    ip_address: str = "",
) -> tuple[UserRecord, str]:
    """Check the credentials and start a session; return the user and the token.

    Unknown e-mails, wrong passwords, accounts without a password, deactivated
    and locked accounts all raise the same InvalidCredentials, so the answer
    does not reveal which e-mails exist. An address with too many recent
    failures raises AddressThrottled before any password is checked.
    """
    login_throttle.check(ip_address)
    user = session.scalar(
        select(UserRecord).where(UserRecord.email == normalize_email(email)).with_for_update()
    )
    now = now_utc()
    if user is None:
        verify_password(None, password)
        login_throttle.record_failure(ip_address)
        raise InvalidCredentials("Invalid e-mail or password")
    if is_locked(user, now):
        verify_password(None, password)
        login_throttle.record_failure(ip_address)
        raise InvalidCredentials("Invalid e-mail or password")
    if not verify_password(user.password_hash, password) or user.disabled_at is not None:
        if user.password_hash is not None and user.disabled_at is None:
            register_failure(user, now)
            session.commit()
        login_throttle.record_failure(ip_address)
        raise InvalidCredentials("Invalid e-mail or password")

    assert user.password_hash is not None
    if _hasher.check_needs_rehash(user.password_hash):
        user.password_hash = hash_password(password)
    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    token = start_session(session, user, user_agent=user_agent, ip_address=ip_address, now=now)
    return user, token


def is_locked(user: UserRecord, now: datetime | None = None) -> bool:
    return user.locked_until is not None and aware(user.locked_until) > (now or now_utc())


def register_failure(user: UserRecord, now: datetime | None = None) -> None:
    """Count a wrong password; the MAX_FAILED_LOGINS-th locks the account."""
    user.failed_logins += 1
    if user.failed_logins >= MAX_FAILED_LOGINS:
        user.failed_logins = 0
        user.locked_until = (now or now_utc()) + LOGIN_LOCK


def check_current_password(session: Session, user: UserRecord, password: str) -> bool:
    """Confirm the signed-in user's password, e.g. before changing it.

    Wrong answers count towards the same lock as sign-in, so a stolen session
    cannot be used to guess the password without limit.
    """
    if is_locked(user):
        assert user.locked_until is not None
        raise AccountLocked(aware(user.locked_until))
    if verify_password(user.password_hash, password):
        user.failed_logins = 0
        return True
    register_failure(user)
    session.commit()
    return False


def start_session(
    session: Session,
    user: UserRecord,
    *,
    user_agent: str = "",
    ip_address: str = "",
    now: datetime | None = None,
) -> str:
    """Create a session for the user and return its token (shown once)."""
    now = now or now_utc()
    # Keep the table bounded: forget the user's long-finished sessions.
    cutoff = now - SESSION_RETENTION
    session.execute(
        delete(UserSessionRecord).where(
            UserSessionRecord.organization_id == user.organization_id,
            UserSessionRecord.user_id == user.id,
            or_(
                UserSessionRecord.revoked_at < cutoff,
                UserSessionRecord.expires_at < cutoff,
                UserSessionRecord.last_seen_at < cutoff - SESSION_IDLE,
            ),
        )
    )
    token = SESSION_PREFIX + secrets.token_urlsafe(32)
    session.add(
        UserSessionRecord(
            public_id=new_session_public_id(),
            organization_id=user.organization_id,
            user_id=user.id,
            token_hash=hash_session_token(token),
            user_agent=user_agent[:255],
            ip_address=ip_address[:64],
            created_at=now,
            last_seen_at=now,
            expires_at=now + SESSION_MAX_AGE,
        )
    )
    session.commit()
    return token


def authenticate_session(session: Session, token: str) -> Principal | None:
    """The principal of a valid session token, or None.

    A session is valid when it is not revoked, not past its maximum age, has
    been used within SESSION_IDLE, and its account is active.
    """
    if not is_well_formed_session_token(token):
        return None
    row = session.execute(
        select(UserSessionRecord, UserRecord)
        .join(
            UserRecord,
            (UserRecord.organization_id == UserSessionRecord.organization_id)
            & (UserRecord.id == UserSessionRecord.user_id),
        )
        .where(UserSessionRecord.token_hash == hash_session_token(token))
    ).first()
    if row is None:
        return None
    record, user = row
    now = now_utc()
    if (
        record.revoked_at is not None
        or aware(record.expires_at) <= now
        or now - aware(record.last_seen_at) > SESSION_IDLE
        or user.disabled_at is not None
    ):
        return None
    if now - aware(record.last_seen_at) >= SESSION_TOUCH_EVERY:
        record.last_seen_at = now
        session.commit()
    return Principal(
        session_id=record.id,
        session_public_id=record.public_id,
        user_id=user.id,
        user_public_id=user.public_id,
        organization_id=user.organization_id,
        role=user.role,
    )


def end_session(session: Session, session_id: str) -> None:
    session.execute(
        update(UserSessionRecord)
        .where(UserSessionRecord.id == session_id, UserSessionRecord.revoked_at.is_(None))
        .values(revoked_at=now_utc())
    )
    session.commit()


def active_sessions(session: Session, principal: Principal) -> list[UserSessionRecord]:
    now = now_utc()
    return list(
        session.scalars(
            select(UserSessionRecord)
            .where(
                UserSessionRecord.organization_id == principal.organization_id,
                UserSessionRecord.user_id == principal.user_id,
                UserSessionRecord.revoked_at.is_(None),
                UserSessionRecord.expires_at > now,
                UserSessionRecord.last_seen_at >= now - SESSION_IDLE,
            )
            .order_by(UserSessionRecord.last_seen_at.desc())
        ).all()
    )


def users_who_can_sign_in(session: Session) -> int:
    """Active accounts with a password, across all organizations."""
    return len(
        session.scalars(
            select(UserRecord.id).where(UserRecord.password_hash.is_not(None), UserRecord.disabled_at.is_(None))
        ).all()
    )
