"""Settings, ID-token validation, and the role policy — the parts with no I/O."""

from __future__ import annotations

import time

import pytest
from hindsight_api.extensions.operation_validator import BankReadOperation, BankWriteOperation

from hindsight_ext_google_sso_acl.acl import (
    ALL_USERS,
    Grant,
    Principal,
    Role,
    effective_role,
    personal_bank_id,
    required_role_for_bank_read,
    required_role_for_bank_write,
)
from hindsight_ext_google_sso_acl.google import GoogleSignInError, identity_from_id_token
from hindsight_ext_google_sso_acl.oauth import pkce_matches, redirect_uri_allowed
from hindsight_ext_google_sso_acl.settings import SsoSettings

from .conftest import BASE_CONFIG, make_id_token


def settings(**overrides: str) -> SsoSettings:
    return SsoSettings.from_config({**BASE_CONFIG, **overrides})


class TestSettings:
    def test_requires_allowed_domains(self) -> None:
        config = dict(BASE_CONFIG)
        del config["allowed_domains"]
        with pytest.raises(ValueError, match="ALLOWED_DOMAINS"):
            SsoSettings.from_config(config)

    def test_rejects_plain_http_outside_localhost(self) -> None:
        with pytest.raises(ValueError, match="https"):
            settings(public_url="http://mem.example.com")
        assert settings(public_url="http://localhost:8888").public_url == "http://localhost:8888"

    def test_control_plane_client_needs_both_halves(self) -> None:
        with pytest.raises(ValueError, match="both"):
            settings(control_plane_client_secret="")

    def test_short_service_key_is_refused(self) -> None:
        with pytest.raises(ValueError, match="32"):
            settings(service_api_key="short")


class TestIdToken:
    def test_accepts_workspace_account(self) -> None:
        identity = identity_from_id_token(settings(), make_id_token("Jane@Example.com"))
        assert identity.email == "jane@example.com"

    @pytest.mark.parametrize(
        ("token", "message"),
        [
            (make_id_token("jane@other.com", hd="other.com"), "may not sign in"),
            # A consumer account whose address is in the domain but hosted elsewhere.
            (make_id_token("jane@example.com", hd="other.com"), "may not sign in"),
            (make_id_token("jane@example.com", aud="someone-else"), "another client"),
            (make_id_token("jane@example.com", verified=False), "not verified"),
            ("not-a-jwt", "Malformed"),
        ],
    )
    def test_refuses(self, token: str, message: str) -> None:
        with pytest.raises(GoogleSignInError, match=message):
            identity_from_id_token(settings(), token)

    def test_refuses_expired(self) -> None:
        with pytest.raises(GoogleSignInError, match="expired"):
            identity_from_id_token(settings(), make_id_token("jane@example.com"), now=time.time() + 3600)


class TestRoles:
    def test_highest_grant_wins_and_shared_counts(self) -> None:
        principal = Principal(
            email="jane@example.com",
            is_admin=False,
            grants=(
                Grant("company", ALL_USERS, Role.READER),
                Grant("company", "jane@example.com", Role.OWNER),
                Grant("team", ALL_USERS, Role.READER),
            ),
        )
        assert effective_role(principal, "company") == Role.OWNER
        assert effective_role(principal, "team") == Role.READER
        assert effective_role(principal, "secret") is None

    def test_admin_owns_everything(self) -> None:
        assert effective_role(Principal(email="a@example.com", is_admin=True), "any") == Role.OWNER

    def test_operation_defaults_and_exceptions(self) -> None:
        assert required_role_for_bank_read(BankReadOperation.LIST_DOCUMENTS) == Role.READER
        assert required_role_for_bank_read(BankReadOperation.LIST_WEBHOOKS) == Role.OWNER
        assert required_role_for_bank_write(BankWriteOperation.DELETE_DOCUMENT) == Role.WRITER
        assert required_role_for_bank_write(BankWriteOperation.DELETE_BANK) == Role.OWNER

    def test_personal_bank_id_is_url_safe(self) -> None:
        assert personal_bank_id("First.Last+x@example.com", "u-") == "u-first-last-x"


class TestOAuthHelpers:
    def test_pkce_s256(self) -> None:
        # RFC 7636 appendix B test vector.
        verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
        assert pkce_matches(verifier, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM")
        assert not pkce_matches(verifier, "wrong")

    @pytest.mark.parametrize(
        ("uri", "allowed"),
        [
            ("http://127.0.0.1:53682/callback", True),
            ("http://localhost:8765/oauth/callback", True),
            ("cursor://anysphere.cursor-retrieval/oauth/callback", True),
            ("https://claude.ai/api/mcp/auth_callback", True),
            ("https://evil.example.net/callback", False),
            ("http://evil.example.net/callback", False),
            ("http://127.0.0.1:1/cb#fragment", False),
        ],
    )
    def test_redirect_uri_rules(self, uri: str, allowed: bool) -> None:
        assert redirect_uri_allowed(settings(), uri) is allowed
