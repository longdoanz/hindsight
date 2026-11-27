"""Who may do what to a bank: roles, and the role each server operation needs.

Pure functions over plain values, so the whole policy is testable without a server or
a database. The validator (validator.py) only gathers the caller's grants and asks here.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import IntEnum

from hindsight_api.extensions.operation_validator import (
    BankReadOperation,
    BankWriteOperation,
    KnowledgeBankReadOperation,
    KnowledgeBankWriteOperation,
)

__all__ = [
    "ALL_USERS",
    "Grant",
    "Principal",
    "Role",
    "effective_role",
    "personal_bank_id",
    "required_role_for_bank_read",
    "required_role_for_bank_write",
    "required_role_for_knowledge_read",
    "required_role_for_knowledge_write",
]

#: Grant principal meaning "every signed-in user". A ``*:reader`` grant makes a bank shared.
ALL_USERS = "*"


class Role(IntEnum):
    """Ordered: a higher role includes everything a lower one may do."""

    READER = 1
    WRITER = 2
    OWNER = 3

    @classmethod
    def parse(cls, value: str) -> Role:
        try:
            return cls[value.strip().upper()]
        except KeyError as e:
            raise ValueError(f"Unknown role {value!r}; expected reader, writer or owner") from e

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Grant:
    bank_id: str
    principal: str  # an email, or ALL_USERS
    role: Role


@dataclass(frozen=True)
class Principal:
    """The authenticated caller, as the validator sees it."""

    email: str
    is_admin: bool
    #: Every grant naming this email or ALL_USERS.
    grants: tuple[Grant, ...] = field(default_factory=tuple)


def effective_role(principal: Principal, bank_id: str) -> Role | None:
    """The highest role ``principal`` holds on ``bank_id``; None when it holds none.

    Admins are owners of every bank. Otherwise the caller's own grant and the
    all-users grant both count, and the higher wins — a shared bank's owner keeps
    owning it even though the bank also has a ``*:reader`` grant.
    """
    if principal.is_admin:
        return Role.OWNER
    roles = [g.role for g in principal.grants if g.bank_id == bank_id]
    return max(roles) if roles else None


# ---------------------------------------------------------------------------
# Operation -> required role
#
# Reads default to READER and writes to WRITER; the tables below list only the
# exceptions. An operation upstream adds later therefore lands on the class default:
# a new read is visible to readers, and a new write needs a writer. Destructive and
# administrative writes are pinned to OWNER here by name.
# ---------------------------------------------------------------------------

_BANK_READ_EXCEPTIONS: dict[BankReadOperation, Role] = {
    # Bank config can carry provider settings and webhook targets: not for readers
    # of a shared bank.
    BankReadOperation.GET_BANK_CONFIG: Role.WRITER,
    BankReadOperation.LIST_WEBHOOKS: Role.OWNER,
    BankReadOperation.LIST_WEBHOOK_DELIVERIES: Role.OWNER,
}

_BANK_WRITE_EXCEPTIONS: dict[BankWriteOperation, Role] = {
    BankWriteOperation.DELETE_BANK: Role.OWNER,
    BankWriteOperation.UPDATE_BANK: Role.OWNER,
    BankWriteOperation.UPDATE_BANK_CONFIG: Role.OWNER,
    BankWriteOperation.RESET_BANK_CONFIG: Role.OWNER,
    BankWriteOperation.UPDATE_BANK_DISPOSITION: Role.OWNER,
    BankWriteOperation.SET_BANK_MISSION: Role.OWNER,
    BankWriteOperation.CREATE_BANK_ALIAS: Role.OWNER,
    BankWriteOperation.DELETE_BANK_ALIAS: Role.OWNER,
    BankWriteOperation.CREATE_WEBHOOK: Role.OWNER,
    BankWriteOperation.UPDATE_WEBHOOK: Role.OWNER,
    BankWriteOperation.DELETE_WEBHOOK: Role.OWNER,
    BankWriteOperation.CLEAR_OBSERVATIONS: Role.OWNER,
}

_KNOWLEDGE_READ_EXCEPTIONS: dict[KnowledgeBankReadOperation, Role] = {
    KnowledgeBankReadOperation.GET_KNOWLEDGE_BANK_CONFIG: Role.WRITER,
}

_KNOWLEDGE_WRITE_EXCEPTIONS: dict[KnowledgeBankWriteOperation, Role] = {
    KnowledgeBankWriteOperation.DELETE_KNOWLEDGE_BANK: Role.OWNER,
    KnowledgeBankWriteOperation.UPDATE_KNOWLEDGE_BANK_CONFIG: Role.OWNER,
    KnowledgeBankWriteOperation.RESET_KNOWLEDGE_BANK_CONFIG: Role.OWNER,
}


def required_role_for_bank_read(operation: BankReadOperation) -> Role:
    return _BANK_READ_EXCEPTIONS.get(operation, Role.READER)


def required_role_for_bank_write(operation: BankWriteOperation) -> Role:
    return _BANK_WRITE_EXCEPTIONS.get(operation, Role.WRITER)


def required_role_for_knowledge_read(operation: KnowledgeBankReadOperation) -> Role:
    return _KNOWLEDGE_READ_EXCEPTIONS.get(operation, Role.READER)


def required_role_for_knowledge_write(operation: KnowledgeBankWriteOperation) -> Role:
    return _KNOWLEDGE_WRITE_EXCEPTIONS.get(operation, Role.WRITER)


_BANK_ID_UNSAFE = re.compile(r"[^a-z0-9_-]+")


def personal_bank_id(email: str, prefix: str) -> str:
    """The bank a user owns from first sign-in: prefix + the email's local part.

    The local part is lowercased and anything outside ``[a-z0-9_-]`` becomes ``-`` so
    the id is safe in URLs and MCP paths (``first.last`` -> ``first-last``).
    """
    local = email.split("@", 1)[0].lower()
    return prefix + (_BANK_ID_UNSAFE.sub("-", local).strip("-") or "user")
