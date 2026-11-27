"""Shared state for the three extension slots, and the identity logic they all use.

The server constructs the TENANT, OPERATION_VALIDATOR and HTTP extensions separately.
The tenant extension builds one ``SsoRuntime`` (settings + store + caches) and
publishes it here; the validator and the HTTP extension read it per call. Publishing
happens once per process: the docs on ``Extension.alembic_version_locations`` explain
why the server never constructs an extension a second time.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .acl import ALL_USERS, Grant, Principal, Role, personal_bank_id
from .settings import SsoSettings
from .store import OAuthClient, SsoStore, TokenKind, TokenRecord, UserRecord, utcnow

__all__ = [
    "AuthFailure",
    "IssuedTokens",
    "SsoRuntime",
    "get_runtime",
    "hash_secret",
    "new_secret",
    "set_runtime",
]

logger = logging.getLogger(__name__)

#: Token prefixes say what a credential is at a glance (and let secret scanners match
#: them): access token, refresh token, personal API key.
ACCESS_PREFIX = "hsa_"
REFRESH_PREFIX = "hsr_"
API_KEY_PREFIX = "hsk_"

SERVICE_EMAIL = "service@local"
#: Fixed id of the pre-registered control-plane client (HINDSIGHT_CP_OAUTH_CLIENT_ID default).
CONTROL_PLANE_CLIENT_ID = "hindsight-control-plane"

#: How long a resolved principal (user row + grants) is reused before re-reading the
#: database. Every request authenticates and every operation checks grants, so without
#: a cache each call costs several queries. A grant change made on another replica
#: shows up within this window; changes made on this replica are applied at once.
_PRINCIPAL_TTL_SECONDS = 15.0

_ROTATION_GRACE = timedelta(seconds=60)


def new_secret(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).hexdigest()


class AuthFailure(Exception):
    """A credential was missing, unknown, expired, revoked, or belongs to a disabled user."""


@dataclass(frozen=True)
class IssuedTokens:
    access_token: str
    refresh_token: str
    expires_in: int


@dataclass
class _CachedPrincipal:
    principal: Principal
    loaded_at: float


@dataclass
class SsoRuntime:
    settings: SsoSettings
    store: SsoStore
    _principals: dict[str, _CachedPrincipal] = field(default_factory=dict)
    _service_key_bytes: bytes | None = None

    def __post_init__(self) -> None:
        if self.settings.service_api_key:
            self._service_key_bytes = self.settings.service_api_key.encode("utf-8", "surrogateescape")

    # ------------------------------------------------------------------
    # Credentials -> principal
    # ------------------------------------------------------------------

    async def authenticate_bearer(self, token: str | None) -> Principal:
        """Resolve a bearer credential (access token, API key or service key) to a principal."""
        if not token:
            raise AuthFailure("Missing bearer token")

        if self._service_key_bytes is not None and hmac.compare_digest(
            token.encode("utf-8", "surrogateescape"), self._service_key_bytes
        ):
            return Principal(email=SERVICE_EMAIL, is_admin=True)

        if not token.startswith((ACCESS_PREFIX, API_KEY_PREFIX)):
            # Refresh tokens are only good at /oauth/token, never as a bearer.
            raise AuthFailure("Invalid token")

        now = utcnow()
        record = await self.store.get_token(hash_secret(token))
        if record is None or record.kind == TokenKind.REFRESH or not record.is_live(now):
            raise AuthFailure("Invalid or expired token")
        # Last-used is for the user's key list ("unused for 3 months? revoke it"). Written
        # at most once a minute per key so a busy agent is not a write per call.
        if record.kind == TokenKind.API_KEY and (
            record.last_used_at is None or now - record.last_used_at > timedelta(minutes=1)
        ):
            await self.store.touch_token(record.token_hash, now)
        return await self.principal_for(record.email)

    async def principal_for(self, email: str) -> Principal:
        if email == SERVICE_EMAIL and self._service_key_bytes is not None:
            # The service key has no users row: it is configuration, not a person.
            return Principal(email=SERVICE_EMAIL, is_admin=True)
        cached = self._principals.get(email)
        if cached is not None and time.monotonic() - cached.loaded_at < _PRINCIPAL_TTL_SECONDS:
            return cached.principal
        user = await self.store.get_user(email)
        if user is None or user.disabled:
            self._principals.pop(email, None)
            raise AuthFailure("User is disabled or unknown")
        grants = await self.store.grants_for(email)
        principal = Principal(
            email=email,
            is_admin=user.is_admin or email in self.settings.admin_emails,
            grants=tuple(grants),
        )
        self._principals[email] = _CachedPrincipal(principal=principal, loaded_at=time.monotonic())
        return principal

    def invalidate(self, email: str | None = None) -> None:
        """Drop cached principals after a grant or user change (all of them for ``*`` grants)."""
        if email is None or email == ALL_USERS:
            self._principals.clear()
        else:
            self._principals.pop(email, None)

    # ------------------------------------------------------------------
    # Sign-in
    # ------------------------------------------------------------------

    def email_allowed(self, email: str) -> bool:
        domain = email.rsplit("@", 1)[-1].lower()
        return domain in self.settings.allowed_domains

    async def record_login(self, email: str, name: str | None) -> UserRecord:
        """Upsert the user and give them their personal bank on first sign-in."""
        now = utcnow()
        user = await self.store.upsert_user_login(email, name, now)
        bank_id = personal_bank_id(email, self.settings.personal_bank_prefix)
        existing = await self.store.grants_on_bank(bank_id)
        other_owner = next((g for g in existing if g.role == Role.OWNER and g.principal != email), None)
        if other_owner is not None:
            # Two allowed domains can share a local part (a@x.com, a@y.com). The first
            # user keeps the bank; the second gets none rather than a co-owned one.
            logger.warning("Personal bank %s already owned by another user; not granting it to %s", bank_id, email)
        elif await self.store.ensure_grant(Grant(bank_id=bank_id, principal=email, role=Role.OWNER), granted_by="sso"):
            logger.info("Granted personal bank %s to %s", bank_id, email)
        self.invalidate(email)
        return user

    async def ensure_shared_banks(self) -> None:
        for bank_id in self.settings.shared_bank_ids:
            await self.store.ensure_grant(Grant(bank_id=bank_id, principal=ALL_USERS, role=Role.READER), "config")
        self.invalidate()

    async def ensure_control_plane_client(self) -> None:
        """Register (or update) the control plane as a confidential OAuth client."""
        if not (self.settings.control_plane_redirect_uri and self.settings.control_plane_client_secret):
            return
        await self.store.insert_client(
            OAuthClient(
                client_id=CONTROL_PLANE_CLIENT_ID,
                client_secret_hash=hash_secret(self.settings.control_plane_client_secret),
                redirect_uris=(self.settings.control_plane_redirect_uri,),
                client_name="Hindsight control plane",
            ),
            utcnow(),
        )

    # ------------------------------------------------------------------
    # Token issuance
    # ------------------------------------------------------------------

    async def issue_tokens(self, email: str, client_id: str, family_id: str | None = None) -> IssuedTokens:
        now = utcnow()
        family = family_id or secrets.token_hex(16)
        access = new_secret(ACCESS_PREFIX)
        refresh = new_secret(REFRESH_PREFIX)
        await self.store.insert_token(
            _token(
                access, TokenKind.ACCESS, email, client_id, None, family, now, self.settings.access_token_ttl_seconds
            )
        )
        await self.store.insert_token(
            _token(
                refresh, TokenKind.REFRESH, email, client_id, None, family, now, self.settings.refresh_token_ttl_seconds
            )
        )
        return IssuedTokens(
            access_token=access, refresh_token=refresh, expires_in=self.settings.access_token_ttl_seconds
        )

    async def refresh(self, refresh_token: str, client_id: str) -> IssuedTokens:
        """Rotate a refresh token. Reusing an already-rotated one revokes its whole family.

        Rotation plus replay detection is what OAuth 2.1 asks of servers that hand refresh
        tokens to public clients: a stolen refresh token stops working the first time
        either the thief or the real client uses it after the other.
        """
        now = utcnow()
        record = await self.store.get_token(hash_secret(refresh_token))
        if record is None or record.kind != TokenKind.REFRESH or record.client_id != client_id:
            raise AuthFailure("Invalid refresh token")
        if record.revoked_at is not None:
            # A browser fires requests in parallel, and several can try to refresh the
            # same token at once; only one wins the rotation. A reuse right after the
            # rotation is that race, not a thief, so it is refused without revoking the
            # session (the losers still hold a valid access token). Later reuse is a replay.
            if now - record.revoked_at < _ROTATION_GRACE:
                raise AuthFailure("Refresh token was just rotated")
            if record.family_id:
                logger.warning("Refresh token replay for %s (client %s); revoking the session", record.email, client_id)
                await self.store.revoke_family(record.family_id, now)
            raise AuthFailure("Refresh token was already used")
        if not record.is_live(now):
            raise AuthFailure("Refresh token expired")
        if not await self.store.revoke_token(record.token_hash, now):
            # Lost a race with a concurrent refresh of the same token: same as a replay.
            raise AuthFailure("Refresh token was already used")
        user = await self.store.get_user(record.email)
        if user is None or user.disabled:
            raise AuthFailure("User is disabled or unknown")
        return await self.issue_tokens(record.email, client_id, family_id=record.family_id)

    async def create_api_key(self, email: str, name: str, ttl_days: int | None) -> str:
        now = utcnow()
        key = new_secret(API_KEY_PREFIX)
        ttl = ttl_days * 24 * 60 * 60 if ttl_days else None
        await self.store.insert_token(_token(key, TokenKind.API_KEY, email, None, name, None, now, ttl))
        return key


def _token(
    secret: str,
    kind: TokenKind,
    email: str,
    client_id: str | None,
    name: str | None,
    family_id: str | None,
    now: datetime,
    ttl_seconds: int | None,
) -> TokenRecord:
    return TokenRecord(
        token_hash=hash_secret(secret),
        kind=kind,
        email=email,
        client_id=client_id,
        name=name,
        family_id=family_id,
        expires_at=now + timedelta(seconds=ttl_seconds) if ttl_seconds else None,
        created_at=now,
        last_used_at=None,
        revoked_at=None,
    )


# ---------------------------------------------------------------------------
# Process-wide registry
# ---------------------------------------------------------------------------

_runtime: SsoRuntime | None = None


def set_runtime(runtime: SsoRuntime) -> None:
    global _runtime
    _runtime = runtime


def get_runtime() -> SsoRuntime:
    if _runtime is None:
        raise RuntimeError(
            "Google SSO runtime is not initialised. Set "
            "HINDSIGHT_API_TENANT_EXTENSION=hindsight_ext_google_sso_acl:GoogleSsoTenantExtension "
            "alongside the validator and HTTP extensions of this package."
        )
    return _runtime
