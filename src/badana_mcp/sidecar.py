"""Framework-independent bridge to a product-owned, authenticated HTTP API.

No end-user JWT, gateway secret or arbitrary destination is forwarded. The
backend is the authority for identity, authorization and atomic writes.
"""
import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import asdict, dataclass, replace
import re
import ssl
from time import time
from urllib.parse import urlsplit

import httpx

from .adapters import Capabilities, ControlAdapter, Mutation, Organization, ProductAdapter
from .auth import Identity
from .config import IDENTIFIER, https_url
from .errors import AuthenticationError, Conflict, Forbidden, InvalidInput, SDKError, Unavailable
from .jsonutil import canonical, strict_loads

PREFIX = "/api/badana/bridge/v1"
OPERATIONS = frozenset({"ready", "resolve", "capabilities", "authorize", "execute",
                        "control/catalog", "control/authorize", "control/provision"})
TokenProvider = Callable[[], Awaitable[str]]


class BackendClient:
    """Fixed HTTPS destination; optional mTLS and separate machine bearer credential.

    Trust configuration is operator-owned, never provided by tool input. A
    custom transport is useful for tests; production should use verified TLS.
    """

    def __init__(self, origin: str, token_provider: TokenProvider, *,
                 ssl_context: ssl.SSLContext | None = None,
                 timeout: float = 10, max_bytes: int = 1048576,
                 transport: httpx.AsyncBaseTransport | None = None):
        https_url(origin)
        parsed = urlsplit(origin)
        if parsed.path not in ("", "/"):
            raise ValueError("Backend must be a fixed HTTPS origin")
        if not callable(token_provider):
            raise ValueError("A service credential provider is required")
        if type(timeout) not in (int,float) or not 0 < timeout <= 120:
            raise ValueError("Invalid backend timeout")
        if type(max_bytes) is not int or not 1024 <= max_bytes <= 10 * 1024 * 1024:
            raise ValueError("Invalid backend size limit")
        if ssl_context is not None and (not ssl_context.check_hostname or ssl_context.verify_mode != ssl.CERT_REQUIRED):
            raise ValueError("TLS peer and hostname verification are required")
        self.origin = origin.rstrip("/")
        self.token_provider = token_provider
        self.ssl_context = ssl_context
        self.timeout = timeout
        self.max_bytes = max_bytes
        self.transport = transport

    async def request(self, operation: str, body: dict) -> dict:
        if operation not in OPERATIONS or type(body) is not dict:
            raise InvalidInput()
        try:
            content = canonical(body)
            if len(content) > self.max_bytes:
                raise InvalidInput()
            async with asyncio.timeout(self.timeout):
                token = await self.token_provider()
                if (not isinstance(token,str) or not 1 <= len(token) <= 16384
                        or not token.isascii() or not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*",token)):
                    raise Unavailable()
                headers = {"Authorization":"Bearer " + token, "Content-Type":"application/json",
                           "Accept":"application/json","Accept-Encoding":"identity"}
                async with httpx.AsyncClient(base_url=self.origin, timeout=self.timeout,
                        follow_redirects=False, trust_env=False, verify=self.ssl_context or True,
                        transport=self.transport) as client:
                    async with client.stream("POST", PREFIX + "/" + operation, headers=headers,
                                             content=content) as response:
                        if response.status_code in (401,403):
                            # Never disclose backend credential failures to the caller.
                            raise Forbidden() if response.status_code == 403 else Unavailable()
                        if response.status_code == 409:
                            raise Conflict()
                        if response.status_code in (400,422):
                            raise InvalidInput()
                        if response.status_code != 200:
                            raise Unavailable()
                        if (response.headers.get("content-encoding","identity").lower() != "identity"
                                or response.headers.get("content-type","").split(";",1)[0].strip().lower() != "application/json"):
                            raise Unavailable()
                        data = bytearray()
                        async for chunk in response.aiter_bytes():
                            data.extend(chunk)
                            if len(data) > self.max_bytes:
                                raise Unavailable()
                        result = strict_loads(data)
                        if type(result) is not dict:
                            raise Unavailable()
                        canonical(result)
                        return result
        except SDKError:
            raise
        except Exception as exc:
            raise Unavailable() from exc


@dataclass(frozen=True)
class RemoteUser:
    identity: Identity
    id: str


def _identifier(value):
    if not isinstance(value,str) or not IDENTIFIER.fullmatch(value):
        raise Unavailable()
    return value


def _permissions(value):
    if (not isinstance(value,list) or any(not isinstance(x,str) or not x.strip()
                                         or len(x) > 160 for x in value)):
        raise Unavailable()
    return frozenset(value)


def _principal(principal):
    return {"identity":asdict(principal.identity),"client_id":principal.client_id,
            "scopes":sorted(principal.scopes),"expires_at":principal.expires_at}


def _context(context, tool, arguments):
    if not isinstance(context.user, RemoteUser) or context.user.identity != context.principal.identity:
        raise Forbidden()
    return {"principal":_principal(context.principal),"user_id":context.user.id,
            "organization_id":context.organization.id if context.organization else None,
            "request_id":context.request_id,"tool":tool,"arguments":arguments}


class HTTPProductAdapter(ProductAdapter):
    def __init__(self, backend: BackendClient, *, allow_writes: bool = False):
        if type(allow_writes) is not bool:
            raise ValueError("allow_writes must be explicit")
        self.backend = backend
        self.allow_writes = allow_writes

    async def ready(self):
        return (await self.backend.request("ready",{})).get("ready") is True

    async def resolve_user(self, identity):
        result = await self.backend.request("resolve",{"identity":asdict(identity)})
        uid = result.get("user_id")
        if uid is None:
            return None
        return RemoteUser(identity,_identifier(uid))

    async def capabilities(self, user):
        if not isinstance(user,RemoteUser):
            raise Forbidden()
        result = await self.backend.request("capabilities",{"identity":asdict(user.identity),"user_id":user.id})
        rows = result.get("organizations",[])
        if not isinstance(rows,list):
            raise Unavailable()
        orgs = []
        for row in rows:
            if not isinstance(row,dict) or not isinstance(row.get("name"),str):
                raise Unavailable()
            orgs.append(Organization(_identifier(row.get("id")),row["name"],_permissions(row.get("permissions"))))
        return Capabilities(_permissions(result.get("permissions",[])),tuple(orgs))

    async def authorize(self, context, tool, arguments):
        result = await self.backend.request("authorize",_context(context,tool,arguments))
        return result.get("allowed") is True

    async def write_once(self, context, mutation, execute):
        if not self.allow_writes:
            raise Forbidden()
        # The remote product, not this process, owns the business transaction.
        return await execute(replace(context,transaction=mutation))

    def register_tool(self, sdk, *, name, description, permissions, read_only, input_schema):
        if sdk.adapter is not self:
            raise ValueError("Remote handler must be bound to the SDK's own adapter")
        if type(read_only) is not bool or not read_only and not self.allow_writes:
            raise ValueError("Remote writes require an explicit operator opt-in")

        async def handler(context, **arguments):
            if context.principal.expires_at <= time():
                raise AuthenticationError()
            body = _context(context,name,arguments)
            if read_only:
                if context.transaction is not None:
                    raise Forbidden()
                body["mutation"] = None
            else:
                mutation = context.transaction
                if not isinstance(mutation,Mutation) or mutation.key != context.idempotency_key:
                    raise Forbidden()
                body["mutation"] = asdict(mutation)
            result = await self.backend.request("execute",body)
            if "result" not in result:
                raise Unavailable()
            return result["result"]

        sdk.register_tool(name=name,description=description,permissions=permissions,
                          read_only=read_only,input_schema=input_schema,handler=handler)


class HTTPControlAdapter(ControlAdapter):
    """Use a separate backend credential limited to administrative endpoints."""
    def __init__(self, backend: BackendClient):
        self.backend = backend

    @staticmethod
    def body(request):
        return {"principal":_principal(request.principal),"operation":request.operation,
                "identity":asdict(request.identity),"payload":request.payload,
                "actor_id":request.actor_id,"request_id":request.request_id,
                "mutation":asdict(request.mutation)}

    async def catalog(self, principal):
        return await self.backend.request("control/catalog",{"principal":_principal(principal)})

    async def authorize(self, request):
        result = await self.backend.request("control/authorize",self.body(request))
        return result.get("allowed") is True

    async def provision_once(self, request):
        if request.principal.expires_at <= time():
            raise AuthenticationError()
        result = await self.backend.request("control/provision",self.body(request))
        return _identifier(result.get("user_id"))
