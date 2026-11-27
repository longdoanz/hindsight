"""OAuth 2.1 helpers with no I/O: PKCE, redirect URI rules, client authentication."""

from __future__ import annotations

import base64
import hashlib
import hmac
from urllib.parse import urlparse

from .runtime import hash_secret
from .settings import SsoSettings
from .store import OAuthClient

__all__ = ["client_secret_matches", "pkce_matches", "redirect_uri_allowed"]

_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def pkce_matches(code_verifier: str, code_challenge: str) -> bool:
    """S256 only: ``plain`` gives no protection against an intercepted code (OAuth 2.1 §4.1.1)."""
    if not 43 <= len(code_verifier) <= 128:
        return False
    digest = hashlib.sha256(code_verifier.encode("ascii", "replace")).digest()
    expected = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return hmac.compare_digest(expected, code_challenge)


def redirect_uri_allowed(settings: SsoSettings, uri: str) -> bool:
    """May a dynamically registered client use ``uri`` as its redirect?

    Loopback http on any port (RFC 8252 §7.3, how CLI agents receive the code), or a
    prefix the operator allows (desktop app schemes, hosted agents). Anything else would
    let any website register a client and receive codes for users it phishes.
    """
    parsed = urlparse(uri)
    if parsed.fragment:
        return False
    if parsed.scheme == "http" and parsed.hostname in _LOOPBACK_HOSTS:
        return True
    return any(uri.startswith(prefix) for prefix in settings.redirect_uri_prefixes)


def client_secret_matches(client: OAuthClient, secret: str | None) -> bool:
    """Public clients (no stored secret) need none; confidential ones must present theirs."""
    if client.client_secret_hash is None:
        return True
    if not secret:
        return False
    return hmac.compare_digest(hash_secret(secret), client.client_secret_hash)
