"""Product-owned identity, business permissions, and transactional mutation interfaces."""
from abc import ABC, abstractmethod
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from .auth import Identity, Principal
from .errors import Forbidden


@dataclass(frozen=True)
class Organization:
    id: str
    name: str
    permissions: frozenset[str]


@dataclass(frozen=True)
class Capabilities:
    permissions: frozenset[str] = frozenset()
    organizations: tuple[Organization, ...] = ()


@dataclass(frozen=True)
class ToolContext:
    principal: Principal
    user: Any
    organization: Organization | None
    request_id: str
    idempotency_key: str | None = None
    # Product transaction/execution context; not serialized to the client.
    transaction: Any = None


@dataclass(frozen=True)
class Mutation:
    namespace: str
    key: str
    fingerprint: str


@dataclass(frozen=True)
class ControlRequest:
    principal: Principal
    operation: str
    identity: Identity
    payload: dict
    actor_id: str
    request_id: str
    mutation: Mutation


class ProductAdapter(ABC):
    @abstractmethod
    async def resolve_user(self, identity: Identity) -> Any | None:
        """Return an active local user mapped to the exact (issuer, subject), else None."""

    @abstractmethod
    async def capabilities(self, user: Any) -> Capabilities:
        """Return only active memberships and effective product permissions."""

    @abstractmethod
    async def authorize(self, context: ToolContext, tool: str, arguments: dict) -> bool:
        """Check tool and record-specific business access. Must return literal True."""

    async def ready(self) -> bool:
        return True

    async def write_once(self, context: ToolContext, mutation: Mutation,
                         execute: Callable[[ToolContext], Awaitable[Any]]) -> Any:
        """Implement persistent atomic idempotency in the product's business transaction.

        Same key+fingerprint -> same result; same key+different fingerprint -> Conflict.
        Call execute with a transaction-bound context. Revalidate authorization inside
        the transaction before mutation. Store the result in that transaction.
        The default deliberately disables writes.
        """
        raise Forbidden()


class ControlAdapter(ABC):
    @abstractmethod
    async def catalog(self, principal: Principal) -> dict:
        """Return only organizations and roles assignable by this machine principal."""

    @abstractmethod
    async def authorize(self, request: ControlRequest) -> bool:
        """Explicit delegated product administrative policy. No email-based linking."""

    @abstractmethod
    async def provision_once(self, request: ControlRequest) -> str:
        """Perform authorized provisioning atomically with persistent idempotency.

        Recheck admin policy, identity collisions, tenant and role bounds in the same
        transaction as the mutation; store key/fingerprint/result. Return local user ID.
        """
