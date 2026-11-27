from __future__ import annotations

import base64
import json
import time

import pytest

from hindsight_ext_google_sso_acl.tenant import GoogleSsoTenantExtension

from .memory_store import InMemorySsoStore

CLIENT_ID = "google-client-id.apps.googleusercontent.com"
CP_SECRET = "cp-secret-" + "x" * 32

BASE_CONFIG: dict[str, str] = {
    "public_url": "https://mem.example.com",
    "google_client_id": CLIENT_ID,
    "google_client_secret": "google-secret",
    "allowed_domains": "example.com",
    "admin_emails": "boss@example.com",
    "personal_bank_prefix": "u-",
    "shared_bank_ids": "company",
    "control_plane_redirect_uri": "https://cp.example.com/api/auth/sso/callback",
    "control_plane_client_secret": CP_SECRET,
}


def make_id_token(email: str, *, hd: str | None = "example.com", aud: str = CLIENT_ID, verified: bool = True) -> str:
    """An unsigned ID token: the extension never checks signatures (see google.py)."""
    claims: dict[str, object] = {
        "iss": "https://accounts.google.com",
        "aud": aud,
        "exp": int(time.time()) + 600,
        "email": email,
        "email_verified": verified,
        "name": email.split("@")[0].title(),
    }
    if hd is not None:
        claims["hd"] = hd

    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    return f"{b64(b'{}')}.{b64(json.dumps(claims).encode())}.sig"


@pytest.fixture
def store() -> InMemorySsoStore:
    return InMemorySsoStore()


@pytest.fixture
def tenant(store: InMemorySsoStore) -> GoogleSsoTenantExtension:
    # Constructing the tenant extension publishes the runtime the other slots read.
    return GoogleSsoTenantExtension(dict(BASE_CONFIG), store=store)
