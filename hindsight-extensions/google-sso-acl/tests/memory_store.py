"""In-memory SsoStore with the same semantics as the Postgres one, for tests."""

from __future__ import annotations

import dataclasses
from datetime import datetime

from hindsight_ext_google_sso_acl.acl import ALL_USERS, Grant
from hindsight_ext_google_sso_acl.store import (
    AuthCode,
    OAuthClient,
    PendingAuthorization,
    SsoStore,
    TokenKind,
    TokenRecord,
    UserRecord,
)


class InMemorySsoStore(SsoStore):
    def __init__(self) -> None:
        self.users: dict[str, UserRecord] = {}
        self.grants: dict[tuple[str, str], Grant] = {}
        self.tokens: dict[str, TokenRecord] = {}
        self.clients: dict[str, OAuthClient] = {}
        self.pending: dict[str, PendingAuthorization] = {}
        self.codes: dict[str, AuthCode] = {}

    async def upsert_user_login(self, email: str, name: str | None, now: datetime) -> UserRecord:
        existing = self.users.get(email)
        if existing is None:
            user = UserRecord(email=email, name=name, is_admin=False, disabled=False, created_at=now, last_login_at=now)
        else:
            user = dataclasses.replace(existing, name=name or existing.name, last_login_at=now)
        self.users[email] = user
        return user

    async def get_user(self, email: str) -> UserRecord | None:
        return self.users.get(email)

    async def list_users(self, limit: int, offset: int) -> list[UserRecord]:
        return sorted(self.users.values(), key=lambda u: u.email)[offset : offset + limit]

    async def count_users(self) -> int:
        return len(self.users)

    async def update_user(self, email: str, *, is_admin: bool | None, disabled: bool | None) -> UserRecord | None:
        user = self.users.get(email)
        if user is None:
            return None
        user = dataclasses.replace(
            user,
            is_admin=user.is_admin if is_admin is None else is_admin,
            disabled=user.disabled if disabled is None else disabled,
        )
        self.users[email] = user
        return user

    async def grants_for(self, email: str) -> list[Grant]:
        return [g for g in self.grants.values() if g.principal in (email, ALL_USERS)]

    async def grants_on_bank(self, bank_id: str) -> list[Grant]:
        return sorted((g for g in self.grants.values() if g.bank_id == bank_id), key=lambda g: g.principal)

    async def set_grant(self, grant: Grant, granted_by: str) -> None:
        self.grants[(grant.bank_id, grant.principal)] = grant

    async def ensure_grant(self, grant: Grant, granted_by: str) -> bool:
        key = (grant.bank_id, grant.principal)
        if key in self.grants:
            return False
        self.grants[key] = grant
        return True

    async def delete_grant(self, bank_id: str, principal: str) -> bool:
        return self.grants.pop((bank_id, principal), None) is not None

    async def insert_token(self, record: TokenRecord) -> None:
        self.tokens[record.token_hash] = record

    async def get_token(self, token_hash: str) -> TokenRecord | None:
        return self.tokens.get(token_hash)

    async def touch_token(self, token_hash: str, now: datetime) -> None:
        self.tokens[token_hash] = dataclasses.replace(self.tokens[token_hash], last_used_at=now)

    async def revoke_token(self, token_hash: str, now: datetime) -> bool:
        record = self.tokens.get(token_hash)
        if record is None or record.revoked_at is not None:
            return False
        self.tokens[token_hash] = dataclasses.replace(record, revoked_at=now)
        return True

    async def revoke_family(self, family_id: str, now: datetime) -> None:
        for token_hash, record in list(self.tokens.items()):
            if record.family_id == family_id and record.revoked_at is None:
                self.tokens[token_hash] = dataclasses.replace(record, revoked_at=now)

    async def list_api_keys(self, email: str) -> list[TokenRecord]:
        return [
            t for t in self.tokens.values() if t.email == email and t.kind == TokenKind.API_KEY and t.revoked_at is None
        ]

    async def insert_client(self, client: OAuthClient, now: datetime) -> None:
        self.clients[client.client_id] = client

    async def get_client(self, client_id: str) -> OAuthClient | None:
        return self.clients.get(client_id)

    async def insert_pending(self, pending: PendingAuthorization) -> None:
        self.pending[pending.state] = pending

    async def take_pending(self, state: str, now: datetime) -> PendingAuthorization | None:
        pending = self.pending.pop(state, None)
        return pending if pending is not None and pending.expires_at > now else None

    async def insert_code(self, code: AuthCode) -> None:
        self.codes[code.code_hash] = code

    async def take_code(self, code_hash: str, now: datetime) -> AuthCode | None:
        code = self.codes.pop(code_hash, None)
        return code if code is not None and code.expires_at > now else None

    async def purge_expired(self, now: datetime) -> None:
        self.pending = {k: v for k, v in self.pending.items() if v.expires_at > now}
        self.codes = {k: v for k, v in self.codes.items() if v.expires_at > now}
