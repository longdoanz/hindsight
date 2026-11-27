"""Story: a team shares one server — Google sign-in, a bank each, a shared read-only bank.

Drives the ``google-sso-acl`` extension (hindsight-extensions/google-sso-acl) in a real
server: users sign in through the server's own OAuth endpoints exactly as an MCP client
does, then use the published client with the token they were issued. The only stand-in
is Google's token endpoint, served by a fake that vouches for whichever email the
"code" names.

What it pins is the seam between the extension and the server's hooks: that the roles
the extension grants actually hold on every route a user reaches — including the routes
the server serves without a dedicated validator hook (audit and LLM-request logs), which
the extension closes through the write tag scope.

The fixtures live in this module rather than conftest.py: the extension is a fork-side
addition, and keeping its story in one new file keeps upstream merges conflict-free.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
import uuid
from collections.abc import AsyncIterator, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import aiohttp
import httpx
import pytest
from hindsight_client import Hindsight
from hindsight_client_api.exceptions import ApiException

from hindsight_system_tests import start_hindsight_server
from hindsight_system_tests.payloads import consolidation, extracted, fact

pytestmark = pytest.mark.asyncio

EXTENSION_DIR = Path(__file__).resolve().parents[2] / "hindsight-extensions" / "google-sso-acl"
SCHEMA = "systest_sso"
GOOGLE_CLIENT_ID = "systest-client.apps.googleusercontent.com"
SERVICE_KEY = "systest-service-key-" + "k" * 32
REDIRECT = "http://127.0.0.1:53682/callback"
RUN = uuid.uuid4().hex[:6]
SHARED_BANK = f"systest-company-{RUN}"
# Unique local parts per run: the database outlives the run, and personal banks are
# named after the email.
JANE = f"jane{RUN}@example.com"
BOB = f"bob{RUN}@example.com"


class _FakeGoogle(BaseHTTPRequestHandler):
    """Google's token endpoint: the authorization code *is* the email to vouch for."""

    def do_POST(self) -> None:  # noqa: N802 - http.server's naming
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        email = form["code"][0]
        claims = {
            "iss": "https://accounts.google.com",
            "aud": GOOGLE_CLIENT_ID,
            "exp": int(time.time()) + 600,
            "email": email,
            "email_verified": True,
            "hd": email.split("@")[1],
        }
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        body = json.dumps({"id_token": f"e30.{payload}.sig"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args: object) -> None:
        pass


@pytest.fixture(scope="module")
def fake_google() -> Iterator[str]:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _FakeGoogle)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_address[1]}/token"
    server.shutdown()


@pytest.fixture(scope="module")
def sso_server(stub_server, fake_google: str, tmp_path_factory: pytest.TempPathFactory) -> Iterator[object]:
    server = start_hindsight_server(
        stub_url=stub_server.url,
        log_path=tmp_path_factory.mktemp("sso-server") / "server.log",
        extra_env={
            "PYTHONPATH": str(EXTENSION_DIR),
            "HINDSIGHT_API_DATABASE_SCHEMA": SCHEMA,
            "HINDSIGHT_API_TENANT_EXTENSION": "hindsight_ext_google_sso_acl:GoogleSsoTenantExtension",
            "HINDSIGHT_API_OPERATION_VALIDATOR_EXTENSION": "hindsight_ext_google_sso_acl:BankAclValidatorExtension",
            "HINDSIGHT_API_HTTP_EXTENSION": "hindsight_ext_google_sso_acl:SsoHttpExtension",
            "HINDSIGHT_API_TENANT_SCHEMA": SCHEMA,
            "HINDSIGHT_API_TENANT_PUBLIC_URL": "http://localhost:8888",
            "HINDSIGHT_API_TENANT_GOOGLE_CLIENT_ID": GOOGLE_CLIENT_ID,
            "HINDSIGHT_API_TENANT_GOOGLE_CLIENT_SECRET": "systest-secret",
            "HINDSIGHT_API_TENANT_GOOGLE_TOKEN_URL": fake_google,
            "HINDSIGHT_API_TENANT_ALLOWED_DOMAINS": "example.com",
            "HINDSIGHT_API_TENANT_PERSONAL_BANK_PREFIX": "systest-u-",
            "HINDSIGHT_API_TENANT_SHARED_BANK_IDS": SHARED_BANK,
            "HINDSIGHT_API_TENANT_SERVICE_API_KEY": SERVICE_KEY,
        },
    )
    yield server
    server.stop()


def sign_in(base_url: str, email: str) -> str:
    """The OAuth round trip an MCP client makes; returns the access token."""
    with httpx.Client(base_url=base_url, follow_redirects=False) as http:
        client_id = http.post("/oauth/register", json={"redirect_uris": [REDIRECT]}).json()["client_id"]
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        authorize = http.get(
            "/oauth/authorize",
            params={
                "client_id": client_id,
                "redirect_uri": REDIRECT,
                "response_type": "code",
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "s",
            },
        )
        google_state = parse_qs(urlparse(authorize.headers["location"]).query)["state"][0]
        callback = http.get("/oauth/google/callback", params={"state": google_state, "code": email})
        code = parse_qs(urlparse(callback.headers["location"]).query)["code"][0]
        tokens = http.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": REDIRECT,
                "code_verifier": verifier,
                "client_id": client_id,
            },
        )
        tokens.raise_for_status()
        return tokens.json()["access_token"]


@pytest.fixture
async def as_user(sso_server) -> AsyncIterator[object]:
    clients: list[Hindsight] = []

    def make(token: str) -> Hindsight:
        client = Hindsight(base_url=sso_server.url, api_key=token)
        clients.append(client)
        return client

    yield make
    for client in clients:
        await client.aclose()


async def status_of(call) -> int:
    try:
        await call
    except (ApiException, aiohttp.ClientResponseError) as e:
        # acreate_bank goes through aiohttp directly, the rest through the generated client.
        return e.status
    return 200


async def test_each_user_sees_only_their_banks_and_the_shared_one_is_read_only(sso_server, as_user, llm):
    llm.on_step("extract_facts", contains="Office hours").returns(
        extracted(fact("The office closes at 6pm on Fridays", entities=["office"]))
    )
    # Retain also consolidates in the worker; this story is not about observations.
    llm.on_step("consolidate").returns(consolidation())
    llm.on_step("extract_facts", contains="prefer tea").returns(extracted(fact("Jane prefers tea", entities=["Jane"])))

    # An MCP client's first call is answered with where to sign in.
    unauthenticated = httpx.post(f"{sso_server.url}/mcp/", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert unauthenticated.status_code == 401
    assert "resource_metadata=" in unauthenticated.headers["www-authenticate"]

    # An admin seeds the shared bank.
    admin = as_user(SERVICE_KEY)
    await admin.aretain(bank_id=SHARED_BANK, content="Office hours: we close at 6pm on Fridays.")

    jane_token = sign_in(sso_server.url, JANE)
    bob_token = sign_in(sso_server.url, BOB)
    jane = as_user(jane_token)
    bob = as_user(bob_token)
    jane_bank = f"systest-u-jane{RUN}"

    # Jane's personal bank is hers from her first sign-in; writing to it creates it.
    await jane.aretain(bank_id=jane_bank, content="I prefer tea.")

    # Bob cannot see it — not even that it exists — and it is absent from his list.
    assert await status_of(bob.arecall(bank_id=jane_bank, query="tea")) == 404
    bob_banks = {b.bank_id for b in (await bob.banks.list_banks()).banks}
    assert jane_bank not in bob_banks
    assert SHARED_BANK in bob_banks

    # Everyone reads the shared bank, nobody but its owners writes to it.
    shared = await bob.arecall(bank_id=SHARED_BANK, query="When does the office close?")
    assert any("6pm" in r.text for r in shared.results)
    assert await status_of(bob.aretain(bank_id=SHARED_BANK, content="Free pizza on Fridays")) == 403

    # Routes without a validator hook of their own: a reader cannot read the shared
    # bank's audit or LLM-request logs, which would show other users' queries.
    assert await status_of(bob.audit.list_audit_logs(bank_id=SHARED_BANK)) == 403
    # The Python wrapper exposes no LLM-request API, so this one goes over HTTP.
    llm_requests = httpx.get(
        f"{sso_server.url}/v1/default/banks/{SHARED_BANK}/llm-requests",
        headers={"Authorization": f"Bearer {bob_token}"},
    )
    assert llm_requests.status_code == 403, llm_requests.text

    # Jane shares her bank with Bob as a reader: he can now recall from it, not write.
    granted = httpx.put(
        f"{sso_server.url}/ext/sso/banks/{jane_bank}/grants",
        headers={"Authorization": f"Bearer {jane_token}"},
        json={"principal": BOB, "role": "reader"},
    )
    assert granted.status_code == 200, granted.text
    assert await status_of(bob.arecall(bank_id=jane_bank, query="tea")) == 200
    assert await status_of(bob.aretain(bank_id=jane_bank, content="Jane likes coffee")) == 403

    # Users create banks under their own prefix only.
    assert await status_of(bob.acreate_bank(bank_id=f"systest-u-bob{RUN}-notes")) == 200
    # Outside it, the id is answered like a bank he cannot see.
    assert await status_of(bob.acreate_bank(bank_id=f"systest-random-{RUN}")) == 404
