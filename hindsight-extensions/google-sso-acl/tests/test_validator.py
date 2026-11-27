"""The validator against the server's own hook contexts, as the engine calls them."""

from __future__ import annotations

import inspect

import pytest
from hindsight_api.extensions.operation_validator import (
    BankReadContext,
    BankReadOperation,
    BankWriteContext,
    BankWriteOperation,
    CreateBankContext,
    OperationValidatorExtension,
    PrecheckContext,
    PrecheckOperation,
    RecallContext,
    RetainContext,
    TagScopeContext,
)
from hindsight_api.models import RequestContext

from hindsight_ext_google_sso_acl import BankAclValidatorExtension
from hindsight_ext_google_sso_acl.acl import Grant, Role
from hindsight_ext_google_sso_acl.tenant import GoogleSsoTenantExtension

from .memory_store import InMemorySsoStore

JANE = "jane@example.com"
BOB = "bob@example.com"


@pytest.fixture
async def validator(tenant: GoogleSsoTenantExtension, store: InMemorySsoStore) -> BankAclValidatorExtension:
    await tenant.runtime.ensure_shared_banks()  # "company" is readable by everyone
    await tenant.runtime.record_login(JANE, "Jane")  # owns u-jane
    await tenant.runtime.record_login(BOB, "Bob")  # owns u-bob
    await store.set_grant(Grant("team", BOB, Role.WRITER), "test")
    return BankAclValidatorExtension({})


def ctx(email: str) -> RequestContext:
    return RequestContext(api_key="hsa_x", tenant_id=email)


async def test_owner_reads_and_writes_own_bank(validator: BankAclValidatorExtension) -> None:
    assert (await validator.validate_retain(RetainContext("u-jane", [], ctx(JANE)))).allowed
    write = BankWriteContext("u-jane", BankWriteOperation.DELETE_BANK, ctx(JANE))
    assert (await validator.validate_bank_write(write)).allowed


async def test_other_users_bank_is_invisible(validator: BankAclValidatorExtension) -> None:
    result = await validator.validate_recall(RecallContext("u-bob", "q", ctx(JANE)))
    assert not result.allowed and result.status_code == 404
    # Routes without their own hook see nothing, and no whole-bank operation (empty write scope).
    scope = await validator.resolve_tag_scope(TagScopeContext("u-bob", ctx(JANE)))
    assert scope is not None and scope[0].tags == ["__sso_no_access__"]
    assert await validator.resolve_write_tag_scope(TagScopeContext("u-bob", ctx(JANE))) == []


async def test_shared_bank_is_read_only(validator: BankAclValidatorExtension) -> None:
    assert (await validator.validate_recall(RecallContext("company", "q", ctx(JANE)))).allowed
    read = BankReadContext("company", BankReadOperation.LIST_DOCUMENTS, ctx(JANE))
    assert (await validator.validate_bank_read(read)).allowed

    retain = await validator.validate_retain(RetainContext("company", [], ctx(JANE)))
    assert not retain.allowed and retain.status_code == 403
    files = await validator.precheck(PrecheckContext(PrecheckOperation.FILES_RETAIN, "company", ctx(JANE)))
    assert not files.allowed
    # The empty write scope is what closes routes without a dedicated hook (file
    # uploads, audit and LLM-request logs): the server refuses them to scoped callers.
    assert await validator.resolve_write_tag_scope(TagScopeContext("company", ctx(JANE))) == []
    assert await validator.resolve_write_tag_scope(TagScopeContext("u-jane", ctx(JANE))) is None


async def test_writer_cannot_do_owner_things(validator: BankAclValidatorExtension) -> None:
    assert (await validator.validate_retain(RetainContext("team", [], ctx(BOB)))).allowed
    delete = await validator.validate_bank_write(BankWriteContext("team", BankWriteOperation.DELETE_BANK, ctx(BOB)))
    assert not delete.allowed and delete.status_code == 403


async def test_admin_from_config_owns_everything(validator: BankAclValidatorExtension, tenant) -> None:
    await tenant.runtime.record_login("boss@example.com", "Boss")
    write = BankWriteContext("u-bob", BankWriteOperation.DELETE_BANK, ctx("boss@example.com"))
    assert (await validator.validate_bank_write(write)).allowed
    assert (await validator.bank_list_scope(ctx("boss@example.com"))).bank_ids is None


async def test_internal_work_is_accepted(validator: BankAclValidatorExtension) -> None:
    internal = RequestContext(internal=True)
    assert (await validator.validate_retain(RetainContext("u-bob", [], internal))).allowed


async def test_missing_identity_is_refused(validator: BankAclValidatorExtension) -> None:
    # Returned, not raised: the server does not map a raised rejection on every path.
    result = await validator.validate_recall(RecallContext("company", "q", RequestContext(api_key="x")))
    assert not result.allowed and result.status_code == 401


async def test_bank_list_shows_only_granted_banks(validator: BankAclValidatorExtension) -> None:
    scope = await validator.bank_list_scope(ctx(JANE))
    assert scope.bank_ids == ["company", "u-jane"]


async def test_users_create_banks_only_under_their_prefix(
    validator: BankAclValidatorExtension, store: InMemorySsoStore
) -> None:
    assert (await validator.validate_create_bank(CreateBankContext("u-jane", ctx(JANE)))).allowed
    assert (await validator.validate_create_bank(CreateBankContext("u-jane-notes", ctx(JANE)))).allowed
    assert (await store.grants_on_bank("u-jane-notes"))[0].role == Role.OWNER
    # Once created, it is Jane's to write.
    assert (await validator.validate_retain(RetainContext("u-jane-notes", [], ctx(JANE)))).allowed

    assert not (await validator.validate_create_bank(CreateBankContext("random", ctx(JANE)))).allowed
    assert not (await validator.validate_create_bank(CreateBankContext("u-bob-x", ctx(JANE)))).allowed
    # A bank id someone already holds a grant on cannot be claimed by creating it.
    await store.set_grant(Grant("u-jane-reserved", BOB, Role.READER), "admin")
    assert not (await validator.validate_create_bank(CreateBankContext("u-jane-reserved", ctx(JANE)))).allowed


def test_every_authorization_hook_is_overridden() -> None:
    """Fails when upstream adds a hook this extension has not decided on.

    The base class accepts by default, so a new ``validate_*`` / ``resolve_*`` /
    ``*_list_scope`` hook would silently open whatever it guards. Decide on it, then
    add it here or override it.
    """
    deliberately_inherited = {
        # Post-query list filters: the *_list_scope hooks run instead when they return a scope.
        "filter_bank_list",
        "filter_knowledge_bank_list",
        # Not authorization: content review of extracted facts / consolidation output.
        "filter_retain_facts",
        "filter_consolidation_actions",
        # Per-user MCP tool lists: in multi-bank mode the bank here is only the default
        # one, so hiding write tools would block writes to other banks. The hooks enforce.
        "filter_mcp_tools",
    }
    hook_names = {
        name
        for name, _ in inspect.getmembers(OperationValidatorExtension, inspect.isfunction)
        if name.startswith(("validate_", "resolve_", "filter_", "precheck")) or name.endswith("_list_scope")
    }
    not_overridden = {
        name
        for name in hook_names - deliberately_inherited
        if getattr(BankAclValidatorExtension, name) is getattr(OperationValidatorExtension, name)
    }
    assert not not_overridden, f"New validator hooks need an access decision: {sorted(not_overridden)}"
