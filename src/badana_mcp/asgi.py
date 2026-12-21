"""Minimal stateless ASGI transport for the DanaPol MCP contract.

The core has no dependency on this module or any web framework. The transport
implements the tools-only 2025 Streamable HTTP profile, with JSON responses.
"""
from collections.abc import Iterable
import asyncio
import logging
import re

from .core import BadanaSDK, VERSION
from .errors import AuthenticationError, InvalidInput, SDKError
from .jsonutil import canonical, strict_loads
from .gateway import GatewayProofVerifier, HEADER

logger = logging.getLogger(__name__)
SUPPORTED_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26")


class Request:
    def __init__(self, scope):
        self.scope = scope
        self.headers = {}
        for key, value in scope.get("headers", []):
            self.headers.setdefault(key.lower().decode("ascii"), []).append(value.decode("latin-1"))

    def header(self, name):
        values = self.headers.get(name, [])
        if len(values) > 1:
            raise InvalidInput()
        return values[0] if values else None

    def token(self):
        value = self.header("authorization") or ""
        scheme, separator, token = value.partition(" ")
        if scheme.lower() != "bearer" or not separator or not token or any(c.isspace() for c in token):
            raise AuthenticationError()
        return token


async def response(send, status, value=None, headers=()):
    content = b"" if value is None else canonical(value)
    items = [(b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff"),
             (b"content-length", str(len(content)).encode())]
    if value is not None:
        items.append((b"content-type", b"application/json"))
    items.extend(headers)
    await send({"type":"http.response.start","status":status,"headers":items})
    await send({"type":"http.response.body","body":content})


async def read_json(req, receive, limit):
    ct = req.header("content-type") or ""
    if ct.split(";",1)[0].strip().lower() != "application/json":
        raise InvalidInput()
    body = bytearray()
    while True:
        event = await receive()
        if event["type"] != "http.request":
            raise InvalidInput()
        body.extend(event.get("body", b""))
        if len(body) > limit:
            raise InvalidInput()
        if not event.get("more_body", False):
            break
    try:
        return strict_loads(body)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise InvalidInput() from exc


def rpc_error(id_, code, message):
    return {"jsonrpc":"2.0","id":id_,"error":{"code":code,"message":message}}


class _ASGITransport:
    def __init__(self, sdk: BadanaSDK, *, allowed_hosts: Iterable[str],
                 allowed_origins: Iterable[str] = (), request_timeout: float = 30,
                 max_concurrency: int = 64):
        if isinstance(allowed_hosts,str) or isinstance(allowed_origins,str):
            raise ValueError("Provide collections, not strings")
        self.allowed_hosts = frozenset(h.lower() for h in allowed_hosts)
        if not self.allowed_hosts or any(not re.fullmatch(r"[a-z0-9.\[\]:-]+",h) for h in self.allowed_hosts):
            raise ValueError("Explicit Host allowlist required (include port when used)")
        from .config import https_url
        from urllib.parse import urlsplit
        self.allowed_origins = frozenset(allowed_origins)
        for origin in self.allowed_origins:
            https_url(origin)
            if urlsplit(origin).path:
                raise ValueError("Origins must not contain paths")
        if type(max_concurrency) is not int or not 1 <= max_concurrency <= 4096:
            raise ValueError("Invalid max_concurrency")
        if type(request_timeout) not in (int,float) or not 0 < request_timeout <= 300:
            raise ValueError("Invalid request_timeout")
        self.request_timeout = request_timeout
        self.max_concurrency = max_concurrency
        self._inflight = 0
        self.sdk = sdk
        self.sdk.registry.freeze()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            while True:
                event = await receive()
                if event["type"] == "lifespan.startup":
                    await send({"type":"lifespan.startup.complete"})
                elif event["type"] == "lifespan.shutdown":
                    await send({"type":"lifespan.shutdown.complete"})
                    return
            return
        if scope["type"] != "http":
            if scope["type"] == "websocket":
                await send({"type":"websocket.close","code":1008})
            return
        if self._inflight >= self.max_concurrency:
            await response(send,503,{"error":"busy"},[(b"retry-after",b"1")])
            return
        self._inflight += 1
        started = False

        async def tracked_send(event):
            nonlocal started
            if event["type"] == "http.response.start":
                started = True
            await send(event)

        try:
            req = Request(scope)
            host, origin = req.header("host"), req.header("origin")
            if not host or host.lower() not in self.allowed_hosts or (origin is not None and origin not in self.allowed_origins):
                await response(send,403,{"error":"forbidden"})
                return
            async with asyncio.timeout(self.request_timeout):
                await self.authorized_dispatch(req, receive, tracked_send)
        except SDKError as exc:
            headers = [(b"www-authenticate",b'Bearer')] if exc.status == 401 else []
            if not started:
                await response(send,exc.status,{"error":exc.code,"message":exc.public_message},headers)
        except Exception:
            # Do not log request, token, body or exception text from a product adapter.
            logger.error("SDK transport failed")
            if not started:
                await response(send,503,{"error":"unavailable","message":"Service unavailable."})
        finally:
            self._inflight -= 1

    async def authorized_dispatch(self, req, receive, send):
        # Base transport has no ingress authorization policy: fail closed.
        raise AuthenticationError()

    async def dispatch(self, req, receive, send):
        sdk = self.sdk
        route, method = req.scope["path"], req.scope["method"]
        c = sdk.config
        get_routes = ("/health/live","/health/ready","/api/mcp/manifest/",c.capabilities_path,"/api/badana/v1/catalog/")
        post_routes = (c.mcp_path,"/api/badana/v1/provisioning/")
        if route not in get_routes + post_routes:
            await response(send,404,{"error":"not_found"})
            return
        if method != ("GET" if route in get_routes else "POST"):
            await response(send,405,{"error":"method_not_allowed"},
                           [(b"allow",b"GET" if route in get_routes else b"POST")])
            return
        if route == "/health/live":
            await response(send,200,{"status":"ok"})
        elif route == "/health/ready":
            ready = await sdk.adapter.ready()
            await response(send,200 if ready is True else 503,{"status":"ok" if ready is True else "unavailable"})
        elif route == "/api/mcp/manifest/":
            await response(send,200,sdk.manifest())
        elif route == c.capabilities_path:
            await response(send,200,await sdk.capabilities(req.token()))
        elif route == "/api/badana/v1/catalog/":
            await response(send,200,await sdk.catalog(req.token()))
        elif route == "/api/badana/v1/provisioning/":
            token = req.token()
            # Authenticate before reading a possibly expensive body.
            await sdk.authenticate(token,control=True)
            body = await read_json(req,receive,sdk.max_bytes)
            await response(send,200,await sdk.provision(token,body,
                request=req.header("x-request-id"),idempotency_key=req.header("idempotency-key")))
        else:
            await self.mcp(req,receive,send)

    async def mcp_list_tools(self, req, token):
        return await self.sdk.list_tools(token, organization=req.header("x-organization-id"))

    async def mcp_call_tool(self, req, token, name, arguments):
        return await self.sdk.call_tool(token, name, arguments, organization=req.header("x-organization-id"),
            request=req.header("x-request-id"), idempotency_key=req.header("idempotency-key"))

    async def authenticate_mcp(self, token):
        await self.sdk.authenticate(token)

    async def mcp(self, req, receive, send):
        sdk = self.sdk
        token = req.token()
        await self.authenticate_mcp(token)
        version = req.header("mcp-protocol-version")
        if version is not None and version not in SUPPORTED_VERSIONS:
            await response(send,400,{"error":"unsupported_protocol_version"})
            return
        accept = req.header("accept") or ""
        if not any(part.split(";",1)[0].strip().lower() == "application/json" for part in accept.split(",")):
            await response(send,406,{"error":"json_response_required"})
            return
        try:
            body = await read_json(req,receive,sdk.max_bytes)
        except InvalidInput:
            await response(send,400,rpc_error(None,-32700,"Invalid JSON request"))
            return
        id_ = body.get("id") if isinstance(body,dict) else None
        if (not isinstance(body,dict) or body.get("jsonrpc") != "2.0"
                or not isinstance(body.get("method"),str)
                or ("id" in body and (type(id_) not in (str,int) or isinstance(id_,str) and len(id_) > 256))):
            await response(send,400,rpc_error(None,-32600,"Invalid request"))
            return
        method = body["method"]
        params = body.get("params",{})
        if not isinstance(params,dict):
            await response(send,400,rpc_error(id_,-32602,"Invalid params"))
            return
        if "id" not in body:
            # No request without an ID can execute a tool.
            await response(send,202)
            return
        try:
            if method == "initialize":
                requested = params.get("protocolVersion")
                if not isinstance(requested,str):
                    raise InvalidInput()
                result = {"protocolVersion":requested if requested in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0],
                          "capabilities":{"tools":{"listChanged":False}},
                          "serverInfo":{"name":sdk.config.service_slug,"version":VERSION}}
            elif method == "ping":
                result = {}
            elif method == "tools/list":
                if params.get("cursor") is not None:
                    raise InvalidInput()
                result = {"tools":await self.mcp_list_tools(req,token)}
            elif method == "tools/call":
                name, arguments = params.get("name"), params.get("arguments",{})
                if not isinstance(name,str):
                    raise InvalidInput()
                try:
                    value = await self.mcp_call_tool(req,token,name,arguments)
                    # Use text and structured JSON for compatibility with the current gateway.
                    structured = value if isinstance(value,dict) else {"value":value}
                    result = {"content":[{"type":"text","text":canonical(value).decode()}],
                              "structuredContent":structured,"isError":False}
                except SDKError as exc:
                    result = {"content":[{"type":"text","text":exc.public_message}],"isError":True}
            else:
                await response(send,200,rpc_error(id_,-32601,"Method not found"))
                return
            envelope = {"jsonrpc":"2.0","id":id_,"result":result}
            # Gateway may cap the entire HTTP envelope; avoid duplicating large tool data.
            if len(canonical(envelope)) > sdk.max_bytes and method == "tools/call" and "structuredContent" in result:
                result["content"] = [{"type":"text","text":"See structuredContent."}]
            if len(canonical(envelope)) > sdk.max_bytes:
                await response(send,200,rpc_error(id_,-32603,"Result too large"))
                return
            await response(send,200,envelope)
        except SDKError as exc:
            await response(send,200,rpc_error(id_,-32602 if exc.status == 422 else -32603,exc.public_message))


class ASGIApplication(_ASGITransport):
    """Original signed-request profile. No automatic fallback to OBO."""
    def __init__(self, sdk: BadanaSDK, *, allowed_hosts: Iterable[str],
                 allowed_origins: Iterable[str] = (), request_timeout: float = 30,
                 max_concurrency: int = 64, gateway_proof: GatewayProofVerifier):
        if sdk.config.auth_profile != "signed":
            raise ValueError("Signed transport requires signed SDK profile")
        if not isinstance(gateway_proof, GatewayProofVerifier):
            raise ValueError("A pinned gateway proof verifier is required")
        self.gateway_proof = gateway_proof
        super().__init__(sdk, allowed_hosts=allowed_hosts, allowed_origins=allowed_origins,
                         request_timeout=request_timeout, max_concurrency=max_concurrency)

    async def authorized_dispatch(self, req, receive, send):
        scope = req.scope
        # Health is deliberately minimal and public. Every product data
        # or metadata route requires proof from the trusted gateway.
        c = self.sdk.config
        protected = ("/api/mcp/manifest/", c.capabilities_path, c.mcp_path,
                     "/api/badana/v1/catalog/", "/api/badana/v1/provisioning/")
        if scope["path"] in protected:
            # GET/POST are the only supported protocol methods. The
            # transport will return 405 for unsupported methods.
            if scope["method"] in ("GET", "POST"):
                raw = scope.get("raw_path") or scope["path"].encode("ascii")
                query = scope.get("query_string", b"")
                target = (raw + (b"?" + query if query else b"")).decode("ascii")
                expected = self.gateway_proof.verify(req.header(HEADER), method=scope["method"],
                                                     target=target, header=req.header)
                body = bytearray()
                while True:
                    event = await receive()
                    if event["type"] != "http.request":
                        raise InvalidInput()
                    body.extend(event.get("body", b""))
                    if len(body) > self.sdk.max_bytes:
                        raise InvalidInput()
                    if not event.get("more_body", False):
                        break
                self.gateway_proof.verify_body(expected, body)
                delivered = False
                async def verified_receive():
                    nonlocal delivered
                    if delivered:
                        return await receive()
                    delivered = True
                    return {"type":"http.request","body":bytes(body),"more_body":False}
                await self.dispatch(req, verified_receive, send)
                return
        await self.dispatch(req, receive, send)
