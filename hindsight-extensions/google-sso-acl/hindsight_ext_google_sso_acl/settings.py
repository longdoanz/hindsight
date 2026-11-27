"""Configuration for the Google SSO + bank ACL extension.

The extension spans three server slots (TENANT, OPERATION_VALIDATOR, HTTP), and the
loader hands each slot only the env vars under its own prefix. Every setting lives
under the TENANT prefix — the tenant extension is the one that authenticates — and
the other two slots read the same parsed settings through ``runtime.get_runtime()``
instead of asking the operator to repeat them three times.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlparse

__all__ = ["SsoSettings"]

_SCHEMA_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_BANK_PREFIX_RE = re.compile(r"^[a-z0-9_-]*$")

# Redirect URIs a dynamically registered MCP client may use without the operator
# listing them. Loopback (any port) is always allowed: it is how CLI agents (Claude
# Code, Codex, Gemini CLI) receive the code, and RFC 8252 §7.3 asks servers to accept
# any port there. The rest are the desktop/web agents that register fixed callbacks.
DEFAULT_REDIRECT_URI_PREFIXES: tuple[str, ...] = (
    "cursor://",
    "vscode://",
    "vscode-insiders://",
    "windsurf://",
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
)

_DAY = 24 * 60 * 60


def _csv(raw: str | None) -> tuple[str, ...]:
    if not raw:
        return ()
    return tuple(part.strip() for part in raw.split(",") if part.strip())


def _int(config: dict[str, str], key: str, default: int) -> int:
    raw = config.get(key)
    if raw is None or raw.strip() == "":
        return default
    try:
        value = int(raw)
    except ValueError as e:
        raise ValueError(f"HINDSIGHT_API_TENANT_{key.upper()} must be an integer, got {raw!r}") from e
    if value <= 0:
        raise ValueError(f"HINDSIGHT_API_TENANT_{key.upper()} must be positive, got {value}")
    return value


@dataclass(frozen=True)
class SsoSettings:
    """Parsed, validated settings. Built once by the tenant extension at startup."""

    #: Externally reachable base URL of the API (no trailing slash). It is the OAuth
    #: issuer and the base of every redirect Google and MCP clients are sent to.
    public_url: str
    google_client_id: str
    google_client_secret: str
    #: Email domains allowed to sign in (e.g. ``example.com``). Required: an SSO that
    #: accepted any Google account would hand the server to the whole internet.
    allowed_domains: frozenset[str]
    #: Emails that are admins regardless of the users table — the bootstrap path, since
    #: nobody can be promoted through the admin API before an admin exists.
    admin_emails: frozenset[str]
    #: Personal bank id = prefix + email local part (``longdt3`` -> ``u-longdt3``).
    personal_bank_prefix: str
    #: Banks every signed-in user may read. Ensured as ``*:reader`` grants at startup.
    shared_bank_ids: tuple[str, ...]
    #: Users may create banks named ``<personal bank>-<anything>`` and own them.
    allow_user_banks: bool
    #: Postgres schema holding both the banks and the extension's tables. All users
    #: share it — a shared bank is only possible when banks live in one schema.
    schema: str
    access_token_ttl_seconds: int
    refresh_token_ttl_seconds: int
    #: Redirect URI prefixes accepted at dynamic client registration, besides loopback.
    redirect_uri_prefixes: tuple[str, ...]
    #: Pre-registered confidential OAuth client used by the control plane. Both set or
    #: both unset; unset means the control plane is not wired to SSO.
    control_plane_redirect_uri: str | None
    control_plane_client_secret: str | None
    #: Optional static key treated as an admin principal (``service@local``) — for
    #: scripts and bootstrap. Unset by default.
    service_api_key: str | None
    #: Google's token endpoint. Overridable for an egress proxy, and so the system tests
    #: can stand in a fake Google; defaults to the real one.
    google_token_url: str = "https://oauth2.googleapis.com/token"

    @property
    def issuer(self) -> str:
        return self.public_url

    @property
    def google_redirect_uri(self) -> str:
        return f"{self.public_url}/oauth/google/callback"

    @classmethod
    def from_config(cls, config: dict[str, str]) -> SsoSettings:
        """Parse the TENANT-slot config dict (keys lowercased, prefix stripped)."""
        missing = [
            k
            for k in ("public_url", "google_client_id", "google_client_secret", "allowed_domains")
            if not config.get(k)
        ]
        if missing:
            names = ", ".join(f"HINDSIGHT_API_TENANT_{k.upper()}" for k in missing)
            raise ValueError(f"Google SSO extension is missing required settings: {names}")

        public_url = config["public_url"].strip().rstrip("/")
        parsed = urlparse(public_url)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError("HINDSIGHT_API_TENANT_PUBLIC_URL must be an absolute http(s) URL")
        if parsed.scheme == "http" and parsed.hostname not in ("localhost", "127.0.0.1"):
            # OAuth 2.1 requires TLS for every endpoint except local development.
            raise ValueError("HINDSIGHT_API_TENANT_PUBLIC_URL must use https outside localhost")

        schema = config.get("schema", "public").strip() or "public"
        if not _SCHEMA_RE.match(schema):
            raise ValueError(f"Invalid HINDSIGHT_API_TENANT_SCHEMA {schema!r}")

        prefix = config.get("personal_bank_prefix", "").strip().lower()
        if not _BANK_PREFIX_RE.match(prefix):
            raise ValueError("HINDSIGHT_API_TENANT_PERSONAL_BANK_PREFIX may hold only a-z, 0-9, '_' and '-'")

        cp_redirect = (config.get("control_plane_redirect_uri") or "").strip() or None
        cp_secret = (config.get("control_plane_client_secret") or "").strip() or None
        if bool(cp_redirect) != bool(cp_secret):
            raise ValueError(
                "Set both HINDSIGHT_API_TENANT_CONTROL_PLANE_REDIRECT_URI and "
                "HINDSIGHT_API_TENANT_CONTROL_PLANE_CLIENT_SECRET, or neither"
            )
        if cp_secret is not None and len(cp_secret) < 32:
            raise ValueError("HINDSIGHT_API_TENANT_CONTROL_PLANE_CLIENT_SECRET must be at least 32 characters")

        service_key = (config.get("service_api_key") or "").strip() or None
        if service_key is not None and len(service_key) < 32:
            raise ValueError("HINDSIGHT_API_TENANT_SERVICE_API_KEY must be at least 32 characters")

        domains = frozenset(d.lower().lstrip("@") for d in _csv(config.get("allowed_domains")))
        extra_prefixes = _csv(config.get("redirect_uri_prefixes"))

        return cls(
            public_url=public_url,
            google_client_id=config["google_client_id"].strip(),
            google_client_secret=config["google_client_secret"].strip(),
            allowed_domains=domains,
            admin_emails=frozenset(e.lower() for e in _csv(config.get("admin_emails"))),
            personal_bank_prefix=prefix,
            shared_bank_ids=_csv(config.get("shared_bank_ids")),
            allow_user_banks=config.get("allow_user_banks", "true").strip().lower() in ("1", "true", "yes"),
            schema=schema,
            access_token_ttl_seconds=_int(config, "access_token_ttl_seconds", 60 * 60),
            refresh_token_ttl_seconds=_int(config, "refresh_token_ttl_seconds", 30 * _DAY),
            redirect_uri_prefixes=DEFAULT_REDIRECT_URI_PREFIXES + extra_prefixes,
            control_plane_redirect_uri=cp_redirect,
            control_plane_client_secret=cp_secret,
            service_api_key=service_key,
            google_token_url=(config.get("google_token_url") or "").strip() or "https://oauth2.googleapis.com/token",
        )
