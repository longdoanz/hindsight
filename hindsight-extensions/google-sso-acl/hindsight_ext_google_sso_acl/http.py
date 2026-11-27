"""HTTP slot: the OAuth authorization server, the signed-in user's API, and the admin API.

Root routes (``get_root_router``):

* ``/.well-known/oauth-protected-resource`` and ``/.well-known/oauth-authorization-server``
  — discovery documents MCP clients read after their first 401.
* ``/oauth/register`` (RFC 7591 dynamic registration), ``/oauth/authorize``,
  ``/oauth/google/callback``, ``/oauth/token``, ``/oauth/revoke``.

Hindsight is the authorization server and Google is only the identity provider behind
it: MCP clients need dynamic client registration and Google offers none, and issuing
our own tokens lets an admin revoke a session or a key without touching Google.

``/ext/sso/...`` routes (``get_router``): the caller's profile and API keys, and the
admin/owner API for users and bank grants.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import logging
import secrets
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Annotated
from urllib.parse import unquote, urlencode

from fastapi import APIRouter, Form, Header, HTTPException, Path, Query
from fastapi.responses import JSONResponse, RedirectResponse
from hindsight_api.extensions.http import HttpExtension
from pydantic import BaseModel, Field

from .acl import ALL_USERS, Grant, Principal, Role, effective_role, personal_bank_id
from .google import GoogleSignInError, build_authorize_url, exchange_code
from .oauth import client_secret_matches, pkce_matches, redirect_uri_allowed
from .runtime import AuthFailure, SsoRuntime, get_runtime, hash_secret
from .store import AuthCode, OAuthClient, PendingAuthorization, TokenRecord, utcnow

if TYPE_CHECKING:
    from hindsight_api.engine.memory_engine import MemoryEngine

__all__ = ["SsoHttpExtension"]

logger = logging.getLogger(__name__)

_PENDING_TTL = timedelta(minutes=10)
_CODE_TTL = timedelta(minutes=5)
_NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}

# Module level, not inside the router builder: with postponed annotations FastAPI resolves
# parameter types from module globals, and a local alias silently became a query param.
AuthHeader = Annotated[str | None, Header()]


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class ProtectedResourceMetadata(BaseModel):
    resource: str
    authorization_servers: list[str]
    bearer_methods_supported: list[str] = ["header"]
    resource_name: str = "Hindsight"


class AuthorizationServerMetadata(BaseModel):
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    registration_endpoint: str
    revocation_endpoint: str
    response_types_supported: list[str] = ["code"]
    grant_types_supported: list[str] = ["authorization_code", "refresh_token"]
    code_challenge_methods_supported: list[str] = ["S256"]
    token_endpoint_auth_methods_supported: list[str] = ["none", "client_secret_post", "client_secret_basic"]
    authorization_response_iss_parameter_supported: bool = True


class ClientRegistrationRequest(BaseModel):
    redirect_uris: list[str] = Field(min_length=1, max_length=10)
    client_name: str | None = Field(default=None, max_length=200)


class ClientRegistrationResponse(BaseModel):
    client_id: str
    client_id_issued_at: int
    redirect_uris: list[str]
    client_name: str | None
    token_endpoint_auth_method: str = "none"
    grant_types: list[str] = ["authorization_code", "refresh_token"]
    response_types: list[str] = ["code"]


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int
    refresh_token: str


class GrantOut(BaseModel):
    bank_id: str
    principal: str
    role: str


class MeResponse(BaseModel):
    email: str
    is_admin: bool
    #: The API's public base URL, for building MCP connection URLs.
    public_url: str
    personal_bank_id: str
    grants: list[GrantOut]


class ApiKeyOut(BaseModel):
    id: str
    name: str | None
    created_at: datetime
    last_used_at: datetime | None
    expires_at: datetime | None


class ApiKeyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    ttl_days: int | None = Field(default=None, ge=1, le=3650)


class ApiKeyCreated(ApiKeyOut):
    #: Shown once; only its hash is stored.
    key: str


class ApiKeyList(BaseModel):
    items: list[ApiKeyOut]


class UserOut(BaseModel):
    email: str
    name: str | None
    is_admin: bool
    disabled: bool
    created_at: datetime
    last_login_at: datetime | None


class UserList(BaseModel):
    items: list[UserOut]
    total: int
    limit: int
    offset: int


class UserUpdate(BaseModel):
    is_admin: bool | None = None
    disabled: bool | None = None


class GrantSet(BaseModel):
    #: An email, or ``*`` for every signed-in user.
    principal: str = Field(min_length=1, max_length=320)
    role: str


class GrantList(BaseModel):
    bank_id: str
    items: list[GrantOut]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class _OAuthError(Exception):
    def __init__(self, error: str, description: str, status_code: int = 400) -> None:
        super().__init__(description)
        self.error = error
        self.description = description
        self.status_code = status_code


def _oauth_error_response(e: _OAuthError) -> JSONResponse:
    return JSONResponse(
        {"error": e.error, "error_description": e.description}, status_code=e.status_code, headers=_NO_STORE
    )


def _redirect_with(redirect_uri: str, params: dict[str, str | None]) -> RedirectResponse:
    query = urlencode({k: v for k, v in params.items() if v is not None})
    separator = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(f"{redirect_uri}{separator}{query}", status_code=302)


class _BasicCredentials(BaseModel):
    client_id: str
    client_secret: str


def _parse_basic(authorization: str | None) -> _BasicCredentials | None:
    if not authorization or not authorization.lower().startswith("basic "):
        return None
    try:
        decoded = base64.b64decode(authorization[6:].strip()).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError):
        return None
    client_id, sep, secret = decoded.partition(":")
    if not sep:
        return None
    # RFC 6749 §2.3.1: both parts are form-urlencoded before being joined.
    return _BasicCredentials(client_id=unquote(client_id), client_secret=unquote(secret))


def _bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


async def _caller(authorization: str | None) -> Principal:
    try:
        return await get_runtime().authenticate_bearer(_bearer(authorization))
    except AuthFailure as e:
        raise HTTPException(status_code=401, detail=str(e)) from e


def _require_admin(principal: Principal) -> None:
    if not principal.is_admin:
        raise HTTPException(status_code=403, detail="Admin only")


def _require_bank_owner(principal: Principal, bank_id: str) -> None:
    if effective_role(principal, bank_id) != Role.OWNER:
        # 404 for callers with no role at all, mirroring the validator.
        if effective_role(principal, bank_id) is None:
            raise HTTPException(status_code=404, detail=f"Bank '{bank_id}' not found")
        raise HTTPException(status_code=403, detail="Only the bank's owner or an admin may manage its grants")


def _key_out(record: TokenRecord) -> ApiKeyOut:
    return ApiKeyOut(
        id=record.token_hash[:16],
        name=record.name,
        created_at=record.created_at,
        last_used_at=record.last_used_at,
        expires_at=record.expires_at,
    )


def _grant_out(grant: Grant) -> GrantOut:
    return GrantOut(bank_id=grant.bank_id, principal=grant.principal, role=grant.role.label)


# ---------------------------------------------------------------------------
# Extension
# ---------------------------------------------------------------------------


class SsoHttpExtension(HttpExtension):
    def get_root_router(self, memory: MemoryEngine) -> APIRouter:
        return build_oauth_router()

    def get_router(self, memory: MemoryEngine) -> APIRouter:
        return build_account_router()


def build_oauth_router() -> APIRouter:
    router = APIRouter(tags=["OAuth"])

    def _metadata(runtime: SsoRuntime) -> AuthorizationServerMetadata:
        issuer = runtime.settings.issuer
        return AuthorizationServerMetadata(
            issuer=issuer,
            authorization_endpoint=f"{issuer}/oauth/authorize",
            token_endpoint=f"{issuer}/oauth/token",
            registration_endpoint=f"{issuer}/oauth/register",
            revocation_endpoint=f"{issuer}/oauth/revoke",
        )

    @router.get("/.well-known/oauth-protected-resource", response_model=ProtectedResourceMetadata)
    @router.get("/.well-known/oauth-protected-resource/{resource_path:path}", response_model=ProtectedResourceMetadata)
    async def protected_resource(resource_path: str = "") -> ProtectedResourceMetadata:
        runtime = get_runtime()
        # One authorization server protects every path; the resource is the server origin,
        # which MCP clients accept as a prefix of whatever MCP URL they were given.
        return ProtectedResourceMetadata(
            resource=runtime.settings.public_url, authorization_servers=[runtime.settings.issuer]
        )

    @router.get("/.well-known/oauth-authorization-server", response_model=AuthorizationServerMetadata)
    @router.get("/.well-known/oauth-authorization-server/{suffix:path}", response_model=AuthorizationServerMetadata)
    @router.get("/.well-known/openid-configuration", response_model=AuthorizationServerMetadata)
    async def authorization_server(suffix: str = "") -> AuthorizationServerMetadata:
        return _metadata(get_runtime())

    @router.post("/oauth/register", status_code=201, response_model=ClientRegistrationResponse)
    async def register(body: ClientRegistrationRequest) -> ClientRegistrationResponse | JSONResponse:
        runtime = get_runtime()
        for uri in body.redirect_uris:
            if not redirect_uri_allowed(runtime.settings, uri):
                return _oauth_error_response(_OAuthError("invalid_redirect_uri", f"Redirect URI not allowed: {uri}"))
        now = utcnow()
        client = OAuthClient(
            client_id="mcp_" + secrets.token_hex(16),
            client_secret_hash=None,
            redirect_uris=tuple(body.redirect_uris),
            client_name=body.client_name,
        )
        await runtime.store.insert_client(client, now)
        return ClientRegistrationResponse(
            client_id=client.client_id,
            client_id_issued_at=int(now.timestamp()),
            redirect_uris=list(client.redirect_uris),
            client_name=client.client_name,
        )

    @router.get("/oauth/authorize", response_model=None)
    async def authorize(
        client_id: str,
        redirect_uri: str,
        response_type: str = "code",
        code_challenge: str | None = None,
        code_challenge_method: str | None = None,
        state: str | None = None,
    ) -> RedirectResponse | JSONResponse:
        runtime = get_runtime()
        client = await runtime.store.get_client(client_id)
        # Until the redirect URI is known good, errors go to the browser, never to the URI
        # (RFC 6749 §4.1.2.1) — otherwise this endpoint is an open redirector.
        if client is None:
            return _oauth_error_response(_OAuthError("invalid_client", "Unknown client_id"))
        if redirect_uri not in client.redirect_uris:
            return _oauth_error_response(_OAuthError("invalid_request", "redirect_uri is not registered"))

        def fail(error: str, description: str) -> RedirectResponse:
            return _redirect_with(
                redirect_uri,
                {"error": error, "error_description": description, "state": state, "iss": runtime.settings.issuer},
            )

        if response_type != "code":
            return fail("unsupported_response_type", "Only response_type=code is supported")
        if not code_challenge or code_challenge_method != "S256":
            return fail("invalid_request", "PKCE with code_challenge_method=S256 is required")

        now = utcnow()
        await runtime.store.purge_expired(now)
        google_state = secrets.token_urlsafe(32)
        await runtime.store.insert_pending(
            PendingAuthorization(
                state=google_state,
                client_id=client_id,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                client_state=state,
                expires_at=now + _PENDING_TTL,
            )
        )
        return RedirectResponse(build_authorize_url(runtime.settings, google_state), status_code=302)

    @router.get("/oauth/google/callback", response_model=None)
    async def google_callback(
        state: str,
        code: str | None = None,
        error: str | None = None,
    ) -> RedirectResponse | JSONResponse:
        runtime = get_runtime()
        now = utcnow()
        pending = await runtime.store.take_pending(state, now)
        if pending is None:
            return _oauth_error_response(
                _OAuthError("invalid_request", "Sign-in expired or was already used; start again from your client")
            )

        def back(params: dict[str, str | None]) -> RedirectResponse:
            return _redirect_with(
                pending.redirect_uri, {**params, "state": pending.client_state, "iss": runtime.settings.issuer}
            )

        if error or not code:
            return back({"error": "access_denied", "error_description": error or "Sign-in was cancelled"})
        try:
            identity = await exchange_code(runtime.settings, code)
        except GoogleSignInError as e:
            logger.warning("Google sign-in refused: %s", e)
            return back({"error": "access_denied", "error_description": str(e)})

        user = await runtime.record_login(identity.email, identity.name)
        if user.disabled:
            return back({"error": "access_denied", "error_description": "Your account is disabled"})

        our_code = secrets.token_urlsafe(32)
        await runtime.store.insert_code(
            AuthCode(
                code_hash=hash_secret(our_code),
                client_id=pending.client_id,
                redirect_uri=pending.redirect_uri,
                code_challenge=pending.code_challenge,
                email=identity.email,
                expires_at=now + _CODE_TTL,
            )
        )
        logger.info("Signed in %s for client %s", identity.email, pending.client_id)
        return back({"code": our_code})

    @router.post("/oauth/token", response_model=None)
    async def token(
        grant_type: Annotated[str, Form()],
        code: Annotated[str | None, Form()] = None,
        redirect_uri: Annotated[str | None, Form()] = None,
        code_verifier: Annotated[str | None, Form()] = None,
        refresh_token: Annotated[str | None, Form()] = None,
        client_id: Annotated[str | None, Form()] = None,
        client_secret: Annotated[str | None, Form()] = None,
        authorization: Annotated[str | None, Header()] = None,
    ) -> JSONResponse:
        runtime = get_runtime()
        try:
            client = await _authenticate_client(runtime, client_id, client_secret, authorization)
            if grant_type == "authorization_code":
                if not code or not redirect_uri or not code_verifier:
                    raise _OAuthError("invalid_request", "code, redirect_uri and code_verifier are required")
                stored = await runtime.store.take_code(hash_secret(code), utcnow())
                if (
                    stored is None
                    or stored.client_id != client.client_id
                    or stored.redirect_uri != redirect_uri
                    or not pkce_matches(code_verifier, stored.code_challenge)
                ):
                    raise _OAuthError("invalid_grant", "Invalid, expired or already used authorization code")
                issued = await runtime.issue_tokens(stored.email, client.client_id)
            elif grant_type == "refresh_token":
                if not refresh_token:
                    raise _OAuthError("invalid_request", "refresh_token is required")
                try:
                    issued = await runtime.refresh(refresh_token, client.client_id)
                except AuthFailure as e:
                    raise _OAuthError("invalid_grant", str(e)) from e
            else:
                raise _OAuthError("unsupported_grant_type", f"Unsupported grant_type {grant_type!r}")
        except _OAuthError as e:
            return _oauth_error_response(e)
        body = TokenResponse(
            access_token=issued.access_token, expires_in=issued.expires_in, refresh_token=issued.refresh_token
        )
        return JSONResponse(body.model_dump(), headers=_NO_STORE)

    @router.post("/oauth/revoke", response_model=None)
    async def revoke(token: Annotated[str, Form()]) -> JSONResponse:
        # RFC 7009 §2.2: answer 200 whether or not the token existed, so the endpoint
        # cannot be used to probe for valid tokens.
        runtime = get_runtime()
        now = utcnow()
        record = await runtime.store.get_token(hash_secret(token))
        if record is not None:
            if record.family_id:
                await runtime.store.revoke_family(record.family_id, now)
            else:
                await runtime.store.revoke_token(record.token_hash, now)
        return JSONResponse({}, headers=_NO_STORE)

    return router


async def _authenticate_client(
    runtime: SsoRuntime, client_id: str | None, client_secret: str | None, authorization: str | None
) -> OAuthClient:
    basic = _parse_basic(authorization)
    if basic is not None:
        client_id, client_secret = basic.client_id, basic.client_secret
    if not client_id:
        raise _OAuthError("invalid_client", "client_id is required", status_code=401)
    client = await runtime.store.get_client(client_id)
    if client is None or not client_secret_matches(client, client_secret):
        raise _OAuthError("invalid_client", "Client authentication failed", status_code=401)
    return client


def build_account_router() -> APIRouter:
    router = APIRouter(prefix="/sso", tags=["SSO"])

    @router.get("/me", response_model=MeResponse)
    async def me(authorization: AuthHeader = None) -> MeResponse:
        principal = await _caller(authorization)
        runtime = get_runtime()
        return MeResponse(
            email=principal.email,
            is_admin=principal.is_admin,
            public_url=runtime.settings.public_url,
            personal_bank_id=personal_bank_id(principal.email, runtime.settings.personal_bank_prefix),
            grants=[_grant_out(g) for g in principal.grants],
        )

    @router.get("/me/api-keys", response_model=ApiKeyList)
    async def list_keys(authorization: AuthHeader = None) -> ApiKeyList:
        principal = await _caller(authorization)
        records = await get_runtime().store.list_api_keys(principal.email)
        return ApiKeyList(items=[_key_out(r) for r in records])

    @router.post("/me/api-keys", status_code=201, response_model=ApiKeyCreated)
    async def create_key(body: ApiKeyCreate, authorization: AuthHeader = None) -> ApiKeyCreated:
        principal = await _caller(authorization)
        runtime = get_runtime()
        key = await runtime.create_api_key(principal.email, body.name, body.ttl_days)
        record = await runtime.store.get_token(hash_secret(key))
        if record is None:  # pragma: no cover - just inserted
            raise HTTPException(status_code=500, detail="API key was not stored")
        return ApiKeyCreated(**_key_out(record).model_dump(), key=key)

    @router.delete("/me/api-keys/{key_id}", status_code=204)
    async def revoke_key(
        key_id: Annotated[str, Path(min_length=16, max_length=16)], authorization: AuthHeader = None
    ) -> None:
        principal = await _caller(authorization)
        runtime = get_runtime()
        for record in await runtime.store.list_api_keys(principal.email):
            if record.token_hash[:16] == key_id:
                await runtime.store.revoke_token(record.token_hash, utcnow())
                return
        raise HTTPException(status_code=404, detail="API key not found")

    # --- admin: users ----------------------------------------------------

    @router.get("/users", response_model=UserList)
    async def list_users(
        authorization: AuthHeader = None,
        limit: Annotated[int, Query(ge=1, le=500)] = 100,
        offset: Annotated[int, Query(ge=0)] = 0,
    ) -> UserList:
        _require_admin(await _caller(authorization))
        store = get_runtime().store
        users = await store.list_users(limit, offset)
        return UserList(
            items=[UserOut(**dataclasses.asdict(u)) for u in users],
            total=await store.count_users(),
            limit=limit,
            offset=offset,
        )

    @router.patch("/users/{email}", response_model=UserOut)
    async def update_user(email: str, body: UserUpdate, authorization: AuthHeader = None) -> UserOut:
        _require_admin(await _caller(authorization))
        runtime = get_runtime()
        user = await runtime.store.update_user(email.lower(), is_admin=body.is_admin, disabled=body.disabled)
        if user is None:
            raise HTTPException(status_code=404, detail="User not found")
        runtime.invalidate(user.email)
        return UserOut(**dataclasses.asdict(user))

    # --- bank grants (admin, or the bank's owner) -------------------------

    @router.get("/banks/{bank_id}/grants", response_model=GrantList)
    async def list_grants(bank_id: str, authorization: AuthHeader = None) -> GrantList:
        principal = await _caller(authorization)
        _require_bank_owner(principal, bank_id)
        grants = await get_runtime().store.grants_on_bank(bank_id)
        return GrantList(bank_id=bank_id, items=[_grant_out(g) for g in grants])

    @router.put("/banks/{bank_id}/grants", response_model=GrantOut)
    async def set_grant(bank_id: str, body: GrantSet, authorization: AuthHeader = None) -> GrantOut:
        principal = await _caller(authorization)
        _require_bank_owner(principal, bank_id)
        runtime = get_runtime()
        try:
            role = Role.parse(body.role)
        except ValueError as e:
            raise HTTPException(status_code=422, detail=str(e)) from e
        target = body.principal.strip().lower()
        if target != ALL_USERS and not runtime.email_allowed(target):
            raise HTTPException(status_code=422, detail="Principal must be '*' or an email in an allowed domain")
        if target == ALL_USERS and role > Role.READER and not principal.is_admin:
            # Opening a bank for writing by everyone is an admin decision.
            raise HTTPException(status_code=403, detail="Only admins may give every user more than read access")
        grant = Grant(bank_id=bank_id, principal=target, role=role)
        await runtime.store.set_grant(grant, granted_by=principal.email)
        runtime.invalidate(target)
        return _grant_out(grant)

    @router.delete("/banks/{bank_id}/grants/{grant_principal}", status_code=204)
    async def delete_grant(bank_id: str, grant_principal: str, authorization: AuthHeader = None) -> None:
        principal = await _caller(authorization)
        _require_bank_owner(principal, bank_id)
        runtime = get_runtime()
        target = grant_principal.strip().lower()
        if target == principal.email and not principal.is_admin:
            raise HTTPException(status_code=422, detail="An owner cannot remove their own grant; ask an admin")
        if not await runtime.store.delete_grant(bank_id, target):
            raise HTTPException(status_code=404, detail="Grant not found")
        runtime.invalidate(target)

    return router
