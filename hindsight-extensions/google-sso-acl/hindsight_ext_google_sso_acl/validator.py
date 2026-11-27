"""OPERATION_VALIDATOR slot: may this caller do this to this bank?

Every hook resolves the caller from ``request_context.tenant_id`` (set by the tenant
extension) and compares its role on the bank with the role the operation needs (acl.py).

Two server behaviours shape the policy:

* Work the server runs on its own (``request_context.internal``: worker re-runs,
  consolidation, scheduled refreshes) was authorized when it was submitted and carries
  no user, so it is accepted.
* A few bank routes reach data without a dedicated hook (file-upload retain, audit and
  LLM-request logs). They do all consult the tag-scope hooks, so those are used as a
  second gate: a caller with no role is refused there, and a reader gets an empty
  *write* scope, which the server turns into "no writes of any kind, and no whole-bank
  operations" — closing those paths without patching the server.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from hindsight_api.engine.search.tags import TagGroupLeaf
from hindsight_api.extensions.operation_validator import (
    BankListScope,
    BankReadContext,
    BankReadOperation,
    BankWriteContext,
    ConsolidateContext,
    CreateBankContext,
    CreateKnowledgeBankContext,
    ImportContext,
    KnowledgeBankReadContext,
    KnowledgeBankWriteContext,
    MemoryUpdateContext,
    MentalModelCandidateContext,
    MentalModelGetContext,
    MentalModelRefreshContext,
    OperationValidatorExtension,
    PrecheckContext,
    PrecheckOperation,
    RecallContext,
    ReflectContext,
    RetainContext,
    TagScopeContext,
    ValidationResult,
)
from hindsight_api.models import RequestContext

from .acl import (
    Grant,
    Principal,
    Role,
    effective_role,
    personal_bank_id,
    required_role_for_bank_read,
    required_role_for_bank_write,
    required_role_for_knowledge_read,
    required_role_for_knowledge_write,
)
from .runtime import AuthFailure, get_runtime

if TYPE_CHECKING:
    from hindsight_api.engine.search.tags import TagGroup

__all__ = ["BankAclValidatorExtension"]

_PRECHECK_ROLES: dict[PrecheckOperation, Role] = {
    PrecheckOperation.RECALL: Role.READER,
    PrecheckOperation.REFLECT: Role.READER,
}


#: A tag no memory carries. A read scope requiring it matches nothing.
_NO_ACCESS_TAG = "__sso_no_access__"


@dataclass(frozen=True)
class _ScopeCaller:
    """Who a tag-scope hook is answering for: the server itself, or a user and their role
    on the bank (None for no role, or no usable identity)."""

    internal: bool
    role: Role | None


class _Unauthenticated(Exception):
    """The request reached a validator without a usable identity."""


class BankAclValidatorExtension(OperationValidatorExtension):
    """Per-bank roles (reader / writer / owner) for Google SSO users."""

    # ------------------------------------------------------------------
    # Core decision
    # ------------------------------------------------------------------

    async def _principal(self, request_context: RequestContext) -> Principal | None:
        """The caller, or None for the server's own background work.

        Raises _Unauthenticated; ``_check`` turns it into a rejection. The validate_*
        hooks must *return* a rejection: the server only maps a raised
        OperationValidationError on some paths and answers 500 on others (found by the
        system story — a retain by an unknown principal surfaced as a 500).
        """
        if request_context.internal:
            return None
        email = request_context.tenant_id
        if not email:
            # Reaching a validator without an authenticated tenant means the tenant
            # extension did not run — refuse rather than guess.
            raise _Unauthenticated("Not authenticated")
        try:
            return await get_runtime().principal_for(email)
        except AuthFailure as e:
            raise _Unauthenticated(str(e)) from e

    async def _check(self, request_context: RequestContext, bank_id: str, needed: Role, what: str) -> ValidationResult:
        try:
            principal = await self._principal(request_context)
        except _Unauthenticated as e:
            return ValidationResult.reject(str(e), status_code=401)
        if principal is None:
            return ValidationResult.accept()
        role = effective_role(principal, bank_id)
        if role is None:
            # 404, not 403: a caller with no grant learns nothing about which banks exist.
            return ValidationResult.reject(f"Bank '{bank_id}' not found", status_code=404)
        if role < needed:
            return ValidationResult.reject(
                f"'{what}' on bank '{bank_id}' needs the {needed.label} role; you are a {role.label}",
                status_code=403,
            )
        return ValidationResult.accept()

    # ------------------------------------------------------------------
    # Memory operations
    # ------------------------------------------------------------------

    async def precheck(self, ctx: PrecheckContext) -> ValidationResult:
        # Cheap early refusal before the body is read (large file uploads in particular).
        # The principal is cached, so this costs no query on the hot path.
        needed = _PRECHECK_ROLES.get(ctx.operation, Role.WRITER)
        return await self._check(ctx.request_context, ctx.bank_id, needed, ctx.operation.value)

    async def validate_retain(self, ctx: RetainContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITER, "retain")

    async def validate_recall(self, ctx: RecallContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.READER, "recall")

    async def validate_reflect(self, ctx: ReflectContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.READER, "reflect")

    async def validate_consolidate(self, ctx: ConsolidateContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITER, "consolidate")

    async def validate_memory_update(self, ctx: MemoryUpdateContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITER, "update memory")

    async def validate_mental_model_get(self, ctx: MentalModelGetContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.READER, "get mental model")

    async def validate_mental_model_refresh(self, ctx: MentalModelRefreshContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITER, "refresh mental model")

    async def validate_mental_model_candidate(self, ctx: MentalModelCandidateContext) -> ValidationResult:
        # Runs in the worker on a refresh validate_mental_model_refresh already admitted.
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITER, "refresh mental model")

    # ------------------------------------------------------------------
    # Bank management
    # ------------------------------------------------------------------

    async def validate_bank_read(self, ctx: BankReadContext) -> ValidationResult:
        result = await self._check(
            ctx.request_context, ctx.bank_id, required_role_for_bank_read(ctx.operation), ctx.operation.value
        )
        if result.status_code == 404 and ctx.operation == BankReadOperation.GET_BANK_PROFILE:
            # `PUT /banks/{id}` reads the profile *before* it creates the bank (and only
            # then asks validate_create_bank), so a user creating a bank of their own has no
            # grant yet at this point. Let the read through when they could create the bank;
            # the ownership grant is still made only by validate_create_bank.
            principal = await self._principal(ctx.request_context)
            if principal is not None and await self._creation_refusal(principal, ctx.bank_id) is None:
                return ValidationResult.accept()
        return result

    async def validate_bank_write(self, ctx: BankWriteContext) -> ValidationResult:
        return await self._check(
            ctx.request_context, ctx.bank_id, required_role_for_bank_write(ctx.operation), ctx.operation.value
        )

    async def validate_import(self, ctx: ImportContext) -> ValidationResult:
        return await self._check(ctx.request_context, ctx.bank_id, Role.WRITER, "import")

    async def validate_create_bank(self, ctx: CreateBankContext) -> ValidationResult:
        return await self._authorize_create(ctx.request_context, ctx.bank_id)

    async def _authorize_create(self, request_context: RequestContext, bank_id: str) -> ValidationResult:
        try:
            principal = await self._principal(request_context)
        except _Unauthenticated as e:
            return ValidationResult.reject(str(e), status_code=401)
        if principal is None or effective_role(principal, bank_id) == Role.OWNER:
            # Admins, background work, and the owner of a pre-granted bank (a user's
            # personal bank is granted at first sign-in, before it exists).
            return ValidationResult.accept()
        refusal = await self._creation_refusal(principal, bank_id)
        if refusal is not None:
            return refusal
        runtime = get_runtime()
        # Granted before the bank row exists; if creation then fails the grant names a
        # bank that does not exist, which gives no access to anything.
        await runtime.store.set_grant(Grant(bank_id=bank_id, principal=principal.email, role=Role.OWNER), "sso")
        runtime.invalidate(principal.email)
        return ValidationResult.accept()

    async def _creation_refusal(self, principal: Principal, bank_id: str) -> ValidationResult | None:
        """Why ``principal`` may not create ``bank_id`` — or None when it may."""
        runtime = get_runtime()
        if not runtime.settings.allow_user_banks:
            return ValidationResult.reject("Only admins may create banks", status_code=403)
        own_prefix = personal_bank_id(principal.email, runtime.settings.personal_bank_prefix) + "-"
        if not bank_id.startswith(own_prefix):
            return ValidationResult.reject(
                f"You may create banks named '{own_prefix}<name>'; ask an admin for '{bank_id}'", status_code=403
            )
        if await runtime.store.grants_on_bank(bank_id):
            # Someone already holds a grant on this id (e.g. an admin pre-shared it):
            # creating it must not hand ownership to whoever gets there first.
            return ValidationResult.reject(f"Bank '{bank_id}' is reserved", status_code=403)
        return None

    async def bank_list_scope(self, request_context: RequestContext) -> BankListScope | None:
        return await self._list_scope(request_context)

    async def _list_scope(self, request_context: RequestContext) -> BankListScope:
        try:
            principal = await self._principal(request_context)
        except _Unauthenticated:
            return BankListScope(bank_ids=[])
        if principal is None or principal.is_admin:
            return BankListScope(bank_ids=None)
        return BankListScope(bank_ids=sorted({g.bank_id for g in principal.grants}))

    # ------------------------------------------------------------------
    # Tag scopes — the second gate for routes without a dedicated hook
    # ------------------------------------------------------------------

    async def resolve_tag_scope(self, ctx: TagScopeContext) -> list[TagGroup] | None:
        # Callers with no role are already refused by the per-route hooks; this covers the
        # routes that have none. A scope no row can satisfy makes them see nothing, and
        # (with the empty write scope below) the server refuses them whole-bank reads.
        # Returned, not raised: a raised OperationValidationError is not mapped to a
        # status on every path that consults the scope.
        caller = await self._scope_caller(ctx)
        if not caller.internal and caller.role is None:
            return [TagGroupLeaf(tags=[_NO_ACCESS_TAG], match="all_strict")]
        return None

    async def resolve_write_tag_scope(self, ctx: TagScopeContext) -> list[str] | None:
        caller = await self._scope_caller(ctx)
        if caller.internal:
            return None
        # An empty write scope: every write is outside it, and the server refuses
        # whole-bank operations (audit/LLM logs, stats, export, clone, clears) to any
        # write-scoped caller. Readers of a shared bank therefore cannot read other
        # users' queries out of its logs.
        return [] if caller.role is None or caller.role < Role.WRITER else None

    async def _scope_caller(self, ctx: TagScopeContext) -> _ScopeCaller:
        try:
            principal = await self._principal(ctx.request_context)
        except _Unauthenticated:
            return _ScopeCaller(internal=False, role=None)
        if principal is None:
            return _ScopeCaller(internal=True, role=None)
        return _ScopeCaller(internal=False, role=effective_role(principal, ctx.bank_id))

    # ------------------------------------------------------------------
    # Knowledge banks
    # ------------------------------------------------------------------

    async def validate_knowledge_bank_read(self, ctx: KnowledgeBankReadContext) -> ValidationResult:
        return await self._check(
            ctx.request_context, ctx.bank_id, required_role_for_knowledge_read(ctx.operation), ctx.operation.value
        )

    async def validate_knowledge_bank_write(self, ctx: KnowledgeBankWriteContext) -> ValidationResult:
        return await self._check(
            ctx.request_context, ctx.bank_id, required_role_for_knowledge_write(ctx.operation), ctx.operation.value
        )

    async def validate_create_knowledge_bank(self, ctx: CreateKnowledgeBankContext) -> ValidationResult:
        return await self._authorize_create(ctx.request_context, ctx.bank_id)

    async def knowledge_bank_list_scope(self, request_context: RequestContext) -> BankListScope | None:
        return await self._list_scope(request_context)
