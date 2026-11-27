"""The sign-in flow end to end over HTTP, as an MCP client and the control plane drive it.

Google is the only thing faked: its token endpoint is replaced by a function that
returns an ID token for whichever account the test "signs in" as.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import secrets
from datetime import timedelta
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from hindsight_api.extensions.tenant import AuthenticationError
from hindsight_api.models import RequestContext

from hindsight_ext_google_sso_acl import http as sso_http
from hindsight_ext_google_sso_acl.google import GoogleIdentity, identity_from_id_token
from hindsight_ext_google_sso_acl.runtime import hash_secret
from hindsight_ext_google_sso_acl.tenant import GoogleSsoTenantExtension

from .conftest import CP_SECRET, make_id_token
from .memory_store import InMemorySsoStore

REDIRECT = "http://127.0.0.1:53682/callback"


@pytest.fixture
def client(tenant: GoogleSsoTenantExtension, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    signed_in_as = {"email": "jane@example.com"}

    async def fake_exchange(settings, code: str) -> GoogleIdentity:
        return identity_from_id_token(settings, make_id_token(signed_in_as["email"]))

    monkeypatch.setattr(sso_http, "exchange_code", fake_exchange)
    app = FastAPI()
    app.include_router(sso_http.build_oauth_router())
    app.include_router(sso_http.build_account_router(), prefix="/ext")
    test_client = TestClient(app, follow_redirects=False)
    test_client.signed_in_as = signed_in_as  # type: ignore[attr-defined]
    return test_client


def pkce() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def sign_in(client: TestClient, client_id: str, redirect_uri: str, secret: str | None = None) -> dict:
    verifier, challenge = pkce()
    authorize = client.get(
        "/oauth/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": redirect_uri,
            "response_type": "code",
            "code_challenge": challenge,
            "code_challenge_method": "S256",
            "state": "client-state",
        },
    )
    assert authorize.status_code == 302, authorize.text
    google = urlparse(authorize.headers["location"])
    assert google.netloc == "accounts.google.com"
    google_state = parse_qs(google.query)["state"][0]

    callback = client.get("/oauth/google/callback", params={"state": google_state, "code": "google-code"})
    assert callback.status_code == 302
    back = urlparse(callback.headers["location"])
    params = parse_qs(back.query)
    assert params["state"] == ["client-state"]
    assert "error" not in params, params

    form = {
        "grant_type": "authorization_code",
        "code": params["code"][0],
        "redirect_uri": redirect_uri,
        "code_verifier": verifier,
        "client_id": client_id,
    }
    if secret:
        form["client_secret"] = secret
    tokens = client.post("/oauth/token", data=form)
    assert tokens.status_code == 200, tokens.text
    assert tokens.headers["cache-control"] == "no-store"
    return tokens.json()


def register(client: TestClient) -> str:
    response = client.post("/oauth/register", json={"redirect_uris": [REDIRECT], "client_name": "Claude Code"})
    assert response.status_code == 201, response.text
    return response.json()["client_id"]


def test_discovery_documents(client: TestClient) -> None:
    resource = client.get("/.well-known/oauth-protected-resource/mcp/u-jane/").json()
    assert resource["authorization_servers"] == ["https://mem.example.com"]
    metadata = client.get("/.well-known/oauth-authorization-server").json()
    assert metadata["registration_endpoint"] == "https://mem.example.com/oauth/register"
    assert metadata["code_challenge_methods_supported"] == ["S256"]


async def test_unauthenticated_mcp_call_points_at_discovery(tenant: GoogleSsoTenantExtension) -> None:
    with pytest.raises(AuthenticationError) as e:
        await tenant.authenticate_mcp(RequestContext(api_key=None))
    assert "resource_metadata=" in e.value.headers["WWW-Authenticate"]


async def test_mcp_client_signs_in_and_calls_the_api(client: TestClient, tenant: GoogleSsoTenantExtension) -> None:
    tokens = sign_in(client, register(client), REDIRECT)

    resp = client.get("/ext/sso/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
    me = resp.json()
    assert me["email"] == "jane@example.com"
    assert me["personal_bank_id"] == "u-jane"
    assert {"bank_id": "u-jane", "principal": "jane@example.com", "role": "owner"} in me["grants"]

    # The same token authenticates server requests, carrying the email to the validator.
    request_context = RequestContext(api_key=tokens["access_token"])
    schema = await tenant.authenticate(request_context)
    assert schema.schema_name == "public"
    assert request_context.tenant_id == "jane@example.com"


def test_refresh_rotates_and_replay_revokes_the_session(client: TestClient, store: InMemorySsoStore) -> None:
    client_id = register(client)
    tokens = sign_in(client, client_id, REDIRECT)
    refresh = {"grant_type": "refresh_token", "refresh_token": tokens["refresh_token"], "client_id": client_id}

    rotated = client.post("/oauth/token", data=refresh)
    assert rotated.status_code == 200
    new = rotated.json()
    assert new["refresh_token"] != tokens["refresh_token"]
    new_auth = {"Authorization": f"Bearer {new['access_token']}"}

    # Right after rotation, a parallel request reusing the old token is a race: refused,
    # but the session survives.
    assert client.post("/oauth/token", data=refresh).status_code == 400
    assert client.get("/ext/sso/me", headers=new_auth).status_code == 200

    # Past the grace window, the same reuse is a replay and kills the whole family.
    old_hash = hash_secret(tokens["refresh_token"])
    store.tokens[old_hash] = dataclasses.replace(
        store.tokens[old_hash], revoked_at=store.tokens[old_hash].revoked_at - timedelta(minutes=5)
    )
    replay = client.post("/oauth/token", data=refresh)
    assert replay.status_code == 400 and replay.json()["error"] == "invalid_grant"
    after = client.get("/ext/sso/me", headers=new_auth)
    assert after.status_code == 401


def test_code_is_single_use_and_bound_to_pkce(client: TestClient) -> None:
    client_id = register(client)
    verifier, challenge = pkce()
    location = client.get(
        "/oauth/authorize",
        params={
            "client_id": client_id,
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    ).headers["location"]
    state = parse_qs(urlparse(location).query)["state"][0]
    back = client.get("/oauth/google/callback", params={"state": state, "code": "c"}).headers["location"]
    code = parse_qs(urlparse(back).query)["code"][0]

    wrong = {"grant_type": "authorization_code", "code": code, "redirect_uri": REDIRECT, "client_id": client_id}
    assert client.post("/oauth/token", data={**wrong, "code_verifier": "x" * 43}).status_code == 400
    # The failed attempt consumed the code.
    assert client.post("/oauth/token", data={**wrong, "code_verifier": verifier}).status_code == 400


def test_authorize_never_redirects_to_unregistered_uri(client: TestClient) -> None:
    response = client.get(
        "/oauth/authorize",
        params={
            "client_id": register(client),
            "redirect_uri": "https://evil.example.net/cb",
            "code_challenge": "x",
            "code_challenge_method": "S256",
        },
    )
    assert response.status_code == 400
    assert "location" not in response.headers


def test_registration_refuses_foreign_redirects(client: TestClient) -> None:
    response = client.post("/oauth/register", json={"redirect_uris": ["https://evil.example.net/cb"]})
    assert response.status_code == 400


def test_foreign_domain_is_refused_at_callback(client: TestClient) -> None:
    client.signed_in_as["email"] = "mallory@gmail.com"  # type: ignore[attr-defined]
    _verifier, challenge = pkce()
    location = client.get(
        "/oauth/authorize",
        params={
            "client_id": register(client),
            "redirect_uri": REDIRECT,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    ).headers["location"]
    state = parse_qs(urlparse(location).query)["state"][0]
    back = urlparse(client.get("/oauth/google/callback", params={"state": state, "code": "c"}).headers["location"])
    assert parse_qs(back.query)["error"] == ["access_denied"]


async def test_control_plane_is_a_confidential_client(client: TestClient, tenant: GoogleSsoTenantExtension) -> None:
    await tenant.runtime.ensure_control_plane_client()
    redirect = "https://cp.example.com/api/auth/sso/callback"
    tokens = sign_in(client, "hindsight-control-plane", redirect, secret=CP_SECRET)
    assert tokens["access_token"].startswith("hsa_")

    # Without its secret the control plane's client id is useless.
    refresh = {
        "grant_type": "refresh_token",
        "refresh_token": tokens["refresh_token"],
        "client_id": "hindsight-control-plane",
    }
    assert client.post("/oauth/token", data=refresh).status_code == 401


def test_api_keys_lifecycle(client: TestClient) -> None:
    access = sign_in(client, register(client), REDIRECT)["access_token"]
    auth = {"Authorization": f"Bearer {access}"}

    created = client.post("/ext/sso/me/api-keys", json={"name": "laptop"}, headers=auth)
    assert created.status_code == 201
    key = created.json()["key"]
    assert key.startswith("hsk_")

    # The key works as a bearer on its own, with no refresh needed.
    assert client.get("/ext/sso/me", headers={"Authorization": f"Bearer {key}"}).status_code == 200
    listed = client.get("/ext/sso/me/api-keys", headers=auth).json()["items"]
    assert [k["name"] for k in listed] == ["laptop"]
    assert "key" not in listed[0]

    assert client.delete(f"/ext/sso/me/api-keys/{listed[0]['id']}", headers=auth).status_code == 204
    assert client.get("/ext/sso/me", headers={"Authorization": f"Bearer {key}"}).status_code == 401


async def test_grants_are_managed_by_owner_or_admin(
    client: TestClient, tenant: GoogleSsoTenantExtension, store: InMemorySsoStore
) -> None:
    jane = {"Authorization": f"Bearer {sign_in(client, register(client), REDIRECT)['access_token']}"}
    client.signed_in_as["email"] = "bob@example.com"  # type: ignore[attr-defined]
    bob = {"Authorization": f"Bearer {sign_in(client, register(client), REDIRECT)['access_token']}"}

    # Jane shares her bank with Bob as a reader.
    shared = client.put(
        "/ext/sso/banks/u-jane/grants", json={"principal": "bob@example.com", "role": "reader"}, headers=jane
    )
    assert shared.status_code == 200
    me = client.get("/ext/sso/me", headers=bob).json()
    assert {"bank_id": "u-jane", "principal": "bob@example.com", "role": "reader"} in me["grants"]

    # Bob, a reader, cannot manage Jane's grants; he cannot see the user list either.
    assert (
        client.put(
            "/ext/sso/banks/u-jane/grants", json={"principal": "bob@example.com", "role": "owner"}, headers=bob
        ).status_code
        == 403
    )
    assert client.get("/ext/sso/users", headers=bob).status_code == 403
    # Only an admin may open a bank for writing by everyone.
    assert (
        client.put("/ext/sso/banks/u-jane/grants", json={"principal": "*", "role": "writer"}, headers=jane).status_code
        == 403
    )
    # Grants go to people in the allowed domains only.
    assert (
        client.put(
            "/ext/sso/banks/u-jane/grants", json={"principal": "x@gmail.com", "role": "reader"}, headers=jane
        ).status_code
        == 422
    )

    client.signed_in_as["email"] = "boss@example.com"  # type: ignore[attr-defined]
    boss = {"Authorization": f"Bearer {sign_in(client, register(client), REDIRECT)['access_token']}"}
    users = client.get("/ext/sso/users", headers=boss).json()
    assert users["total"] == 3
    disabled = client.patch("/ext/sso/users/bob@example.com", json={"disabled": True}, headers=boss)
    assert disabled.status_code == 200
    # A disabled user's live tokens stop working at once on this replica.
    assert client.get("/ext/sso/me", headers=bob).status_code == 401
