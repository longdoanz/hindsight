"""The Google side of sign-in: where to send the browser, and turning the code into an identity."""

from __future__ import annotations

import base64
import json
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from urllib.parse import urlencode

from hindsight_api.engine.aiohttp_session import LoopLocalSession, per_phase_timeout
from pydantic import BaseModel, ValidationError

from .settings import SsoSettings

__all__ = ["GoogleIdentity", "GoogleSignInError", "build_authorize_url", "exchange_code", "identity_from_id_token"]

GOOGLE_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_ISSUERS = frozenset({"https://accounts.google.com", "accounts.google.com"})

_session = LoopLocalSession(timeout=per_phase_timeout(15.0, connect=5.0))


class GoogleSignInError(Exception):
    """Google refused the code, or the identity it returned is not allowed in."""


@dataclass(frozen=True)
class GoogleIdentity:
    email: str
    name: str | None


class _TokenResponse(BaseModel):
    id_token: str


class _IdTokenClaims(BaseModel):
    iss: str
    aud: str
    exp: int
    email: str
    email_verified: bool = False
    hd: str | None = None
    name: str | None = None


def build_authorize_url(settings: SsoSettings, state: str) -> str:
    params = {
        "client_id": settings.google_client_id,
        "redirect_uri": settings.google_redirect_uri,
        "response_type": "code",
        "scope": "openid email profile",
        "state": state,
        "prompt": "select_account",
    }
    if len(settings.allowed_domains) == 1:
        # Pre-selects the Workspace account in Google's picker. Only a hint — the
        # domain is enforced on the returned token, never trusted from this parameter.
        params["hd"] = next(iter(settings.allowed_domains))
    return f"{GOOGLE_AUTHORIZE_URL}?{urlencode(params)}"


def identity_from_id_token(settings: SsoSettings, id_token: str, now: float | None = None) -> GoogleIdentity:
    """Validate the claims of an ID token received directly from Google's token endpoint.

    The signature is not checked, and that is deliberate: OpenID Connect Core §3.1.3.7
    lets a client skip it when the token came straight from the token endpoint over TLS
    in exchange for its own client secret — the TLS connection already authenticates
    Google. This keeps the extension free of a JWT/crypto dependency. Never pass a token
    here that arrived any other way (from a browser, a header, a query string).
    """
    parts = id_token.split(".")
    if len(parts) != 3:
        raise GoogleSignInError("Malformed ID token")
    try:
        payload = parts[1] + "=" * (-len(parts[1]) % 4)
        claims = _IdTokenClaims.model_validate(json.loads(base64.urlsafe_b64decode(payload)))
    except (ValueError, ValidationError) as e:
        raise GoogleSignInError("Malformed ID token") from e

    if claims.iss not in _GOOGLE_ISSUERS:
        raise GoogleSignInError("ID token was not issued by Google")
    if claims.aud != settings.google_client_id:
        raise GoogleSignInError("ID token was issued to another client")
    if claims.exp < (now if now is not None else time.time()):
        raise GoogleSignInError("ID token expired")
    if not claims.email_verified:
        raise GoogleSignInError("Google account email is not verified")

    email = claims.email.lower()
    domain = email.rsplit("@", 1)[-1]
    # For Workspace accounts ``hd`` is the hosted domain. Requiring it to match (when
    # present) stops a consumer Gmail account that merely has a matching alias.
    if domain not in settings.allowed_domains or (claims.hd is not None and claims.hd.lower() != domain):
        raise GoogleSignInError(f"Accounts from {domain} may not sign in")
    return GoogleIdentity(email=email, name=claims.name)


async def _post_token_request(settings: SsoSettings, code: str) -> str:
    session = _session.get()
    async with session.post(
        settings.google_token_url,
        data={
            "code": code,
            "client_id": settings.google_client_id,
            "client_secret": settings.google_client_secret,
            "redirect_uri": settings.google_redirect_uri,
            "grant_type": "authorization_code",
        },
    ) as response:
        body = await response.text()
        if response.status != 200:
            # Google's error body names the problem (invalid_grant, redirect_uri_mismatch)
            # and carries no secret, so it is safe to surface.
            raise GoogleSignInError(f"Google token exchange failed ({response.status}): {body[:300]}")
        return body


#: Swappable in tests so the exchange runs without the network.
TokenRequester = Callable[[SsoSettings, str], Awaitable[str]]


async def exchange_code(
    settings: SsoSettings, code: str, requester: TokenRequester = _post_token_request
) -> GoogleIdentity:
    body = await requester(settings, code)
    try:
        tokens = _TokenResponse.model_validate_json(body)
    except ValidationError as e:
        raise GoogleSignInError("Google token response had no id_token") from e
    return identity_from_id_token(settings, tokens.id_token)
