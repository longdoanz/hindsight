"""TENANT slot: who is calling. Every request carries a Hindsight-issued bearer token."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from hindsight_api.extensions.tenant import AuthenticationError, Tenant, TenantContext, TenantExtension
from hindsight_api.models import RequestContext

from .runtime import AuthFailure, SsoRuntime, hash_secret, set_runtime
from .settings import SsoSettings
from .store import PostgresSsoStore, SsoStore, ddl_for_schema

if TYPE_CHECKING:
    import asyncpg

__all__ = ["GoogleSsoTenantExtension"]

logger = logging.getLogger(__name__)


class GoogleSsoTenantExtension(TenantExtension):
    """Authenticates Hindsight-issued tokens and keeps every user in one shared schema.

    Unlike the per-user-schema tenant extensions, all users share ``settings.schema``:
    a bank one user can share with others has to live where both can reach it. Isolation
    between users is per bank, enforced by ``BankAclValidatorExtension``.

    The caller's email is put in ``RequestContext.tenant_id``, which the server carries
    into MCP tool calls and worker tasks; the validator reads it from there.
    """

    def __init__(self, config: dict[str, str], store: SsoStore | None = None) -> None:
        super().__init__(config)
        self.settings = SsoSettings.from_config(config)
        # The store is injectable for tests; in the server it is the Postgres store on the
        # engine's own pool, fetched lazily (the pool opens after extensions are built).
        self.runtime = SsoRuntime(
            settings=self.settings, store=store or PostgresSsoStore(self._pool, self.settings.schema)
        )
        set_runtime(self.runtime)

    async def _pool(self) -> asyncpg.Pool:
        engine = self.context.get_memory_engine()
        # MemoryEngine has no public pool accessor; _get_pool() is what the server's own
        # HttpExtension docs point extensions at.
        return await engine._get_pool()  # type: ignore[attr-defined]

    async def on_startup(self) -> None:
        # The server calls provision_bank_tables only from `hindsight-admin
        # run-db-migration` and tenant provisioning, not on a normal boot, so the
        # tables are also ensured here. The DDL is idempotent; two replicas booting
        # at once can still collide inside CREATE TABLE IF NOT EXISTS (a catalog
        # unique violation), which the retry absorbs.
        await self._ensure_tables()
        await self.runtime.ensure_shared_banks()
        await self.runtime.ensure_control_plane_client()
        logger.info(
            "Google SSO enabled for %s (issuer %s, schema %s)",
            ", ".join(sorted(self.settings.allowed_domains)),
            self.settings.issuer,
            self.settings.schema,
        )

    async def _ensure_tables(self) -> None:
        import asyncpg

        pool = await self._pool()
        for attempt in range(2):
            try:
                async with pool.acquire() as conn:
                    await conn.execute(ddl_for_schema(self.settings.schema))
                return
            except asyncpg.UniqueViolationError:
                if attempt:
                    raise

    async def provision_bank_tables(self, conn: asyncpg.Connection, schema: str) -> None:
        if schema != self.settings.schema:
            return
        await conn.execute(ddl_for_schema(schema))

    def _challenge_headers(self) -> dict[str, str]:
        # MCP clients discover the authorization server from this header (MCP spec,
        # "Authorization Server Discovery"; RFC 9728 §5.1).
        metadata = f"{self.settings.public_url}/.well-known/oauth-protected-resource"
        return {"WWW-Authenticate": f'Bearer resource_metadata="{metadata}"'}

    async def authenticate(self, context: RequestContext) -> TenantContext:
        try:
            principal = await self.runtime.authenticate_bearer(context.api_key)
        except AuthFailure as e:
            raise AuthenticationError(str(e), headers=self._challenge_headers()) from e
        context.tenant_id = principal.email
        if context.api_key:
            # A stable, non-secret id of the credential for usage metering.
            context.api_key_id = hash_secret(context.api_key)[:16]
        return TenantContext(schema_name=self.settings.schema)

    async def authenticate_mcp(self, context: RequestContext) -> TenantContext:
        return await self.authenticate(context)

    async def list_tenants(self) -> list[Tenant]:
        return [Tenant(schema=self.settings.schema)]
