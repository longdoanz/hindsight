"""Persistence for users, grants, tokens and OAuth state.

``SsoStore`` is the interface; ``PostgresSsoStore`` keeps everything in a handful of
``sso_*`` tables in the configured schema, next to the banks they protect. Tests use
an in-memory implementation of the same interface (tests/memory_store.py).

Secrets are never stored: tokens, client secrets and authorization codes are kept as
their SHA-256, so a database dump does not hand out sessions.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING

from .acl import ALL_USERS, Grant, Role

if TYPE_CHECKING:
    import asyncpg

__all__ = [
    "AuthCode",
    "OAuthClient",
    "PendingAuthorization",
    "PostgresSsoStore",
    "SsoStore",
    "TokenKind",
    "TokenRecord",
    "UserRecord",
]

logger = logging.getLogger(__name__)


class TokenKind(StrEnum):
    ACCESS = "access"
    REFRESH = "refresh"
    API_KEY = "api_key"


@dataclass(frozen=True)
class UserRecord:
    email: str
    name: str | None
    is_admin: bool
    disabled: bool
    created_at: datetime
    last_login_at: datetime | None


@dataclass(frozen=True)
class TokenRecord:
    token_hash: str
    kind: TokenKind
    email: str
    client_id: str | None
    #: Human label for API keys ("laptop claude code"); None for OAuth tokens.
    name: str | None
    #: Refresh tokens of one login share a family; reusing a rotated refresh token
    #: revokes the family (OAuth 2.1 §4.3.1 refresh token replay detection).
    family_id: str | None
    expires_at: datetime | None
    created_at: datetime
    last_used_at: datetime | None
    revoked_at: datetime | None

    def is_live(self, now: datetime) -> bool:
        return self.revoked_at is None and (self.expires_at is None or self.expires_at > now)


@dataclass(frozen=True)
class OAuthClient:
    client_id: str
    #: None for public clients (MCP agents use PKCE and no secret).
    client_secret_hash: str | None
    redirect_uris: tuple[str, ...]
    client_name: str | None


@dataclass(frozen=True)
class PendingAuthorization:
    """An /oauth/authorize request waiting for the user to come back from Google."""

    state: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    client_state: str | None
    expires_at: datetime


@dataclass(frozen=True)
class AuthCode:
    code_hash: str
    client_id: str
    redirect_uri: str
    code_challenge: str
    email: str
    expires_at: datetime


class SsoStore(ABC):
    """Everything the extension persists. Implementations must be safe under concurrency."""

    # users -----------------------------------------------------------------
    @abstractmethod
    async def upsert_user_login(self, email: str, name: str | None, now: datetime) -> UserRecord: ...

    @abstractmethod
    async def get_user(self, email: str) -> UserRecord | None: ...

    @abstractmethod
    async def list_users(self, limit: int, offset: int) -> list[UserRecord]: ...

    @abstractmethod
    async def count_users(self) -> int: ...

    @abstractmethod
    async def update_user(self, email: str, *, is_admin: bool | None, disabled: bool | None) -> UserRecord | None: ...

    # grants ----------------------------------------------------------------
    @abstractmethod
    async def grants_for(self, email: str) -> list[Grant]:
        """Grants naming ``email`` or ALL_USERS."""

    @abstractmethod
    async def grants_on_bank(self, bank_id: str) -> list[Grant]: ...

    @abstractmethod
    async def set_grant(self, grant: Grant, granted_by: str) -> None: ...

    @abstractmethod
    async def ensure_grant(self, grant: Grant, granted_by: str) -> bool:
        """Insert ``grant`` unless the principal already holds any grant on the bank.

        Returns True when inserted. Used for defaults (personal bank, shared banks) so a
        role an admin changed is not reset on the next sign-in or restart.
        """

    @abstractmethod
    async def delete_grant(self, bank_id: str, principal: str) -> bool: ...

    # tokens ----------------------------------------------------------------
    @abstractmethod
    async def insert_token(self, record: TokenRecord) -> None: ...

    @abstractmethod
    async def get_token(self, token_hash: str) -> TokenRecord | None: ...

    @abstractmethod
    async def touch_token(self, token_hash: str, now: datetime) -> None: ...

    @abstractmethod
    async def revoke_token(self, token_hash: str, now: datetime) -> bool: ...

    @abstractmethod
    async def revoke_family(self, family_id: str, now: datetime) -> None: ...

    @abstractmethod
    async def list_api_keys(self, email: str) -> list[TokenRecord]: ...

    # OAuth -----------------------------------------------------------------
    @abstractmethod
    async def insert_client(self, client: OAuthClient, now: datetime) -> None: ...

    @abstractmethod
    async def get_client(self, client_id: str) -> OAuthClient | None: ...

    @abstractmethod
    async def insert_pending(self, pending: PendingAuthorization) -> None: ...

    @abstractmethod
    async def take_pending(self, state: str, now: datetime) -> PendingAuthorization | None:
        """Delete and return the pending authorization, if present and unexpired."""

    @abstractmethod
    async def insert_code(self, code: AuthCode) -> None: ...

    @abstractmethod
    async def take_code(self, code_hash: str, now: datetime) -> AuthCode | None:
        """Delete and return the code, if present and unexpired — codes are single-use."""

    @abstractmethod
    async def purge_expired(self, now: datetime) -> None: ...


# ---------------------------------------------------------------------------
# Postgres
# ---------------------------------------------------------------------------

#: Idempotent DDL, run from TenantExtension.provision_bank_tables on every migration
#: sweep. Kept as plain CREATE ... IF NOT EXISTS rather than an Alembic tree: the
#: tables live in one schema, change rarely, and this keeps the extension free of a
#: second migration lifecycle. A column added later goes in as ADD COLUMN IF NOT EXISTS.
_DDL = """
CREATE TABLE IF NOT EXISTS {s}sso_users (
    email TEXT PRIMARY KEY,
    name TEXT,
    is_admin BOOLEAN NOT NULL DEFAULT FALSE,
    disabled BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_login_at TIMESTAMPTZ
);
CREATE TABLE IF NOT EXISTS {s}sso_bank_grants (
    bank_id TEXT NOT NULL,
    principal TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('reader', 'writer', 'owner')),
    granted_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (bank_id, principal)
);
CREATE INDEX IF NOT EXISTS sso_bank_grants_principal_idx ON {s}sso_bank_grants (principal);
CREATE TABLE IF NOT EXISTS {s}sso_tokens (
    token_hash TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('access', 'refresh', 'api_key')),
    email TEXT NOT NULL,
    client_id TEXT,
    name TEXT,
    family_id TEXT,
    expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS sso_tokens_email_idx ON {s}sso_tokens (email, kind);
CREATE INDEX IF NOT EXISTS sso_tokens_family_idx ON {s}sso_tokens (family_id);
CREATE TABLE IF NOT EXISTS {s}sso_oauth_clients (
    client_id TEXT PRIMARY KEY,
    client_secret_hash TEXT,
    redirect_uris TEXT[] NOT NULL,
    client_name TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS {s}sso_pending_authorizations (
    state TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    client_state TEXT,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE TABLE IF NOT EXISTS {s}sso_auth_codes (
    code_hash TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    email TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);
"""


def ddl_for_schema(schema: str) -> str:
    return _DDL.format(s=f'"{schema}".')


PoolProvider = Callable[[], Awaitable["asyncpg.Pool"]]


def _user(row: asyncpg.Record) -> UserRecord:
    return UserRecord(
        email=row["email"],
        name=row["name"],
        is_admin=row["is_admin"],
        disabled=row["disabled"],
        created_at=row["created_at"],
        last_login_at=row["last_login_at"],
    )


def _grant(row: asyncpg.Record) -> Grant:
    return Grant(bank_id=row["bank_id"], principal=row["principal"], role=Role.parse(row["role"]))


def _token(row: asyncpg.Record) -> TokenRecord:
    return TokenRecord(
        token_hash=row["token_hash"],
        kind=TokenKind(row["kind"]),
        email=row["email"],
        client_id=row["client_id"],
        name=row["name"],
        family_id=row["family_id"],
        expires_at=row["expires_at"],
        created_at=row["created_at"],
        last_used_at=row["last_used_at"],
        revoked_at=row["revoked_at"],
    )


class PostgresSsoStore(SsoStore):
    """Store backed by the server's own connection pool.

    The pool comes from ``MemoryEngine._get_pool()`` — the access path the server's
    HttpExtension docs show — fetched lazily because the engine opens it after the
    extensions are constructed.
    """

    def __init__(self, pool_provider: PoolProvider, schema: str) -> None:
        self._pool_provider = pool_provider
        self._s = f'"{schema}".'

    async def _pool(self) -> asyncpg.Pool:
        return await self._pool_provider()

    # users -----------------------------------------------------------------
    async def upsert_user_login(self, email: str, name: str | None, now: datetime) -> UserRecord:
        pool = await self._pool()
        row = await pool.fetchrow(
            f"""
            INSERT INTO {self._s}sso_users (email, name, created_at, last_login_at)
            VALUES ($1, $2, $3, $3)
            ON CONFLICT (email) DO UPDATE SET name = COALESCE(EXCLUDED.name, {self._s}sso_users.name),
                                              last_login_at = EXCLUDED.last_login_at
            RETURNING *
            """,
            email,
            name,
            now,
        )
        return _user(row)

    async def get_user(self, email: str) -> UserRecord | None:
        pool = await self._pool()
        row = await pool.fetchrow(f"SELECT * FROM {self._s}sso_users WHERE email = $1", email)
        return _user(row) if row else None

    async def list_users(self, limit: int, offset: int) -> list[UserRecord]:
        pool = await self._pool()
        rows = await pool.fetch(
            f"SELECT * FROM {self._s}sso_users ORDER BY email LIMIT $1 OFFSET $2",
            limit,
            offset,
        )
        return [_user(r) for r in rows]

    async def count_users(self) -> int:
        pool = await self._pool()
        return int(await pool.fetchval(f"SELECT count(*) FROM {self._s}sso_users"))

    async def update_user(self, email: str, *, is_admin: bool | None, disabled: bool | None) -> UserRecord | None:
        pool = await self._pool()
        row = await pool.fetchrow(
            f"""
            UPDATE {self._s}sso_users
            SET is_admin = COALESCE($2, is_admin), disabled = COALESCE($3, disabled)
            WHERE email = $1
            RETURNING *
            """,
            email,
            is_admin,
            disabled,
        )
        return _user(row) if row else None

    # grants ----------------------------------------------------------------
    async def grants_for(self, email: str) -> list[Grant]:
        pool = await self._pool()
        rows = await pool.fetch(
            f"SELECT bank_id, principal, role FROM {self._s}sso_bank_grants WHERE principal = $1 OR principal = $2",
            email,
            ALL_USERS,
        )
        return [_grant(r) for r in rows]

    async def grants_on_bank(self, bank_id: str) -> list[Grant]:
        pool = await self._pool()
        rows = await pool.fetch(
            f"SELECT bank_id, principal, role FROM {self._s}sso_bank_grants WHERE bank_id = $1 ORDER BY principal",
            bank_id,
        )
        return [_grant(r) for r in rows]

    async def set_grant(self, grant: Grant, granted_by: str) -> None:
        pool = await self._pool()
        await pool.execute(
            f"""
            INSERT INTO {self._s}sso_bank_grants (bank_id, principal, role, granted_by)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (bank_id, principal) DO UPDATE SET role = EXCLUDED.role, granted_by = EXCLUDED.granted_by
            """,
            grant.bank_id,
            grant.principal,
            grant.role.label,
            granted_by,
        )

    async def ensure_grant(self, grant: Grant, granted_by: str) -> bool:
        pool = await self._pool()
        status = await pool.execute(
            f"""
            INSERT INTO {self._s}sso_bank_grants (bank_id, principal, role, granted_by)
            VALUES ($1, $2, $3, $4)
            ON CONFLICT (bank_id, principal) DO NOTHING
            """,
            grant.bank_id,
            grant.principal,
            grant.role.label,
            granted_by,
        )
        return status.endswith(" 1")

    async def delete_grant(self, bank_id: str, principal: str) -> bool:
        pool = await self._pool()
        status = await pool.execute(
            f"DELETE FROM {self._s}sso_bank_grants WHERE bank_id = $1 AND principal = $2",
            bank_id,
            principal,
        )
        return status.endswith(" 1")

    # tokens ----------------------------------------------------------------
    async def insert_token(self, record: TokenRecord) -> None:
        pool = await self._pool()
        await pool.execute(
            f"""
            INSERT INTO {self._s}sso_tokens
                (token_hash, kind, email, client_id, name, family_id, expires_at, created_at)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
            """,
            record.token_hash,
            record.kind.value,
            record.email,
            record.client_id,
            record.name,
            record.family_id,
            record.expires_at,
            record.created_at,
        )

    async def get_token(self, token_hash: str) -> TokenRecord | None:
        pool = await self._pool()
        row = await pool.fetchrow(f"SELECT * FROM {self._s}sso_tokens WHERE token_hash = $1", token_hash)
        return _token(row) if row else None

    async def touch_token(self, token_hash: str, now: datetime) -> None:
        pool = await self._pool()
        await pool.execute(
            f"UPDATE {self._s}sso_tokens SET last_used_at = $2 WHERE token_hash = $1",
            token_hash,
            now,
        )

    async def revoke_token(self, token_hash: str, now: datetime) -> bool:
        pool = await self._pool()
        status = await pool.execute(
            f"UPDATE {self._s}sso_tokens SET revoked_at = $2 WHERE token_hash = $1 AND revoked_at IS NULL",
            token_hash,
            now,
        )
        return status.endswith(" 1")

    async def revoke_family(self, family_id: str, now: datetime) -> None:
        pool = await self._pool()
        await pool.execute(
            f"UPDATE {self._s}sso_tokens SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL",
            family_id,
            now,
        )

    async def list_api_keys(self, email: str) -> list[TokenRecord]:
        pool = await self._pool()
        rows = await pool.fetch(
            f"""
            SELECT * FROM {self._s}sso_tokens
            WHERE email = $1 AND kind = 'api_key' AND revoked_at IS NULL
            ORDER BY created_at DESC
            """,
            email,
        )
        return [_token(r) for r in rows]

    # OAuth -----------------------------------------------------------------
    async def insert_client(self, client: OAuthClient, now: datetime) -> None:
        pool = await self._pool()
        await pool.execute(
            f"""
            INSERT INTO {self._s}sso_oauth_clients (client_id, client_secret_hash, redirect_uris, client_name, created_at)
            VALUES ($1, $2, $3, $4, $5)
            ON CONFLICT (client_id) DO UPDATE SET client_secret_hash = EXCLUDED.client_secret_hash,
                                                  redirect_uris = EXCLUDED.redirect_uris,
                                                  client_name = EXCLUDED.client_name
            """,
            client.client_id,
            client.client_secret_hash,
            list(client.redirect_uris),
            client.client_name,
            now,
        )

    async def get_client(self, client_id: str) -> OAuthClient | None:
        pool = await self._pool()
        row = await pool.fetchrow(f"SELECT * FROM {self._s}sso_oauth_clients WHERE client_id = $1", client_id)
        if not row:
            return None
        return OAuthClient(
            client_id=row["client_id"],
            client_secret_hash=row["client_secret_hash"],
            redirect_uris=tuple(row["redirect_uris"]),
            client_name=row["client_name"],
        )

    async def insert_pending(self, pending: PendingAuthorization) -> None:
        pool = await self._pool()
        await pool.execute(
            f"""
            INSERT INTO {self._s}sso_pending_authorizations
                (state, client_id, redirect_uri, code_challenge, client_state, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            """,
            pending.state,
            pending.client_id,
            pending.redirect_uri,
            pending.code_challenge,
            pending.client_state,
            pending.expires_at,
        )

    async def take_pending(self, state: str, now: datetime) -> PendingAuthorization | None:
        pool = await self._pool()
        # DELETE ... RETURNING makes the take atomic: two callbacks racing on one state
        # cannot both get it.
        row = await pool.fetchrow(
            f"DELETE FROM {self._s}sso_pending_authorizations WHERE state = $1 RETURNING *",
            state,
        )
        if not row or row["expires_at"] <= now:
            return None
        return PendingAuthorization(
            state=row["state"],
            client_id=row["client_id"],
            redirect_uri=row["redirect_uri"],
            code_challenge=row["code_challenge"],
            client_state=row["client_state"],
            expires_at=row["expires_at"],
        )

    async def insert_code(self, code: AuthCode) -> None:
        pool = await self._pool()
        await pool.execute(
            f"""
            INSERT INTO {self._s}sso_auth_codes (code_hash, client_id, redirect_uri, code_challenge, email, expires_at)
            VALUES ($1, $2, $3, $4, $5, $6)
            """,
            code.code_hash,
            code.client_id,
            code.redirect_uri,
            code.code_challenge,
            code.email,
            code.expires_at,
        )

    async def take_code(self, code_hash: str, now: datetime) -> AuthCode | None:
        pool = await self._pool()
        row = await pool.fetchrow(
            f"DELETE FROM {self._s}sso_auth_codes WHERE code_hash = $1 RETURNING *",
            code_hash,
        )
        if not row or row["expires_at"] <= now:
            return None
        return AuthCode(
            code_hash=row["code_hash"],
            client_id=row["client_id"],
            redirect_uri=row["redirect_uri"],
            code_challenge=row["code_challenge"],
            email=row["email"],
            expires_at=row["expires_at"],
        )

    async def purge_expired(self, now: datetime) -> None:
        pool = await self._pool()
        await pool.execute(f"DELETE FROM {self._s}sso_pending_authorizations WHERE expires_at <= $1", now)
        await pool.execute(f"DELETE FROM {self._s}sso_auth_codes WHERE expires_at <= $1", now)
        # Expired OAuth tokens are dead weight; API keys without expiry are kept until revoked,
        # and revoked rows stay a week so a replayed refresh token is still recognised.
        await pool.execute(
            f"""
            DELETE FROM {self._s}sso_tokens
            WHERE (expires_at IS NOT NULL AND expires_at <= $1::timestamptz - interval '7 days')
               OR (revoked_at IS NOT NULL AND revoked_at <= $1::timestamptz - interval '7 days')
            """,
            now,
        )


def utcnow() -> datetime:
    return datetime.now(UTC)
