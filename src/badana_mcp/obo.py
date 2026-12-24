"""Explicit private, read-only transport for standard Keycloak OBO.

Not a fallback for the signed DanaPol profile. Use a dedicated TLS listener
reachable only from the actual gateway proxy; never trust forwarded client IPs.
No machine discovery, public manifest, control plane or writes in this mode.
"""
import ipaddress
import hashlib
import hmac
import re

from .asgi import _ASGITransport, response
from .errors import AuthenticationError, InvalidInput, Forbidden
from .core import BadanaSDK, identifier, safe_result
from .config import IDENTIFIER, https_url
from urllib.parse import urlsplit
from .auth import JWTVerifier

# Explicit private address ranges, excluding loopback, link-local and arbitrary
# public ranges. IP membership supplements, not replaces, product JWT auth.
ORGANIZATIONS_TOOL = "badana_list_organizations"
PRIVATE = tuple(map(ipaddress.ip_network, (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7",
)))


class OBOReadOnlyApplication(_ASGITransport):
    """Separate opt-in profile, accepting only product-audience delegated JWTs.

    Configure the ASGI server with proxy header rewriting disabled. The peer
    must be the actual gateway TCP source, not a public reverse proxy. The
    operator must enforce private network ingress and verified TLS independently.
    Unlike the legacy profile, the JWT does not bind individual request bytes.
    """

    def __init__(self, sdk: BadanaSDK, *, allowed_hosts, trusted_gateway_peers,
                 request_timeout=30, max_concurrency=64, discovery_token_sha256=None):
        if not isinstance(sdk, BadanaSDK) or not isinstance(sdk.user_verifier, JWTVerifier):
            raise ValueError("A configured JWT verifier is required")
        if not sdk.config.requires_organization:
            raise ValueError("Workspace/organization scope is required")
        if sdk.control_adapter is not None or sdk.control_verifier is not None:
            raise ValueError("OBO read-only profile does not support control operations")
        if not sdk.registry.all() or any(not tool.read_only for tool in sdk.registry.all()):
            raise ValueError("OBO profile requires read-only tools")
        self.standard = sdk.config.auth_profile == "obo"
        if discovery_token_sha256 is not None and (
                not self.standard or not isinstance(discovery_token_sha256, str)
                or not re.fullmatch(r"[a-f0-9]{64}", discovery_token_sha256)):
            raise ValueError("Discovery requires a SHA-256 digest in the standard OBO profile")
        self._discovery_token_sha256 = discovery_token_sha256
        if self.standard:
            jwt = sdk.user_verifier.config
            if len(jwt.allowed_clients) != 1 or jwt.max_lifetime > 300 or jwt.allowed_subjects is not None:
                raise ValueError("Standard OBO requires one exchange client and short-lived user tokens")
            if sdk.registry.get(ORGANIZATIONS_TOOL):
                raise ValueError("Reserved OBO tool name")
            # A reference rooted at the original tool schema would resolve
            # differently after nesting under the tenant envelope. Reject it
            # rather than advertising a misleading input contract.
            def has_reference(value):
                if isinstance(value, dict):
                    return ("$ref" in value or "$dynamicRef" in value or
                            any(has_reference(v) for v in value.values()))
                return isinstance(value, list) and any(has_reference(v) for v in value)
            if any(has_reference(t.validator.schema) for t in sdk.registry.all()):
                raise ValueError("Standard OBO requires self-contained inline tool schemas")
        if isinstance(trusted_gateway_peers, (str, bytes)):
            raise ValueError("Configure exact gateway peer addresses")
        try:
            peers = frozenset(ipaddress.ip_address(x) for x in trusted_gateway_peers)
        except (ValueError, TypeError):
            raise ValueError("Configure exact gateway peer addresses") from None
        if not 1 <= len(peers) <= 16 or any(
                not any(ip.version == net.version and ip in net for net in PRIVATE)
                for ip in peers):
            raise ValueError("Configure explicit private gateway peer addresses")
        self.trusted_gateway_peers = peers
        super().__init__(sdk, allowed_hosts=allowed_hosts, allowed_origins=(),
                         request_timeout=request_timeout, max_concurrency=max_concurrency)

    async def __call__(self, scope, receive, send):
        # The private listener already owns the ASGI lifespan; do not add a
        # service or require an application-specific startup command.
        if scope["type"]!="lifespan" or not self.standard:
            return await super().__call__(scope,receive,send)
        import asyncio
        from .enrollment import register_startup
        while True:
            event=await receive()
            if event["type"]=="lifespan.startup":
                try:
                    status=getattr(self,"_registration_status",None)
                    if status=="failed":
                        raise ValueError("Prior SDK registration failed")
                    if status is None:
                        # Keep a failed/uncertain result closed even if an ASGI
                        # host sends a second startup event to the same instance.
                        self._registration_status="failed"
                        await asyncio.to_thread(register_startup,self)
                        self._registration_status="complete"
                    await send({"type":"lifespan.startup.complete"})
                except Exception:
                    # No artifact, manifest, credential or exception content in logs.
                    await send({"type":"lifespan.startup.failed",
                                "message":"Approved SDK registration failed"})
                    return
            elif event["type"]=="lifespan.shutdown":
                await send({"type":"lifespan.shutdown.complete"})
                return

    async def authorized_dispatch(self, req, receive, send):
        # No X-Forwarded-For, Forwarded, X-User, or caller-provided identity.
        try:
            peer = ipaddress.ip_address(req.scope["client"][0])
        except (KeyError, TypeError, ValueError, IndexError):
            raise AuthenticationError() from None
        if req.scope.get("scheme") != "https" or peer not in self.trusted_gateway_peers:
            raise AuthenticationError()
        # Discovery without a real delegated identity is not supported.
        # Manifest is available to trusted operators through the local SDK CLI.
        if req.scope["path"] not in ("/health/live", "/health/ready",
                                      self.sdk.config.capabilities_path, self.sdk.config.mcp_path):
            await response(send,404,{"error":"not_found"})
            return
        await self.dispatch(req, receive, send)

    @staticmethod
    def _organization_descriptor():
        return {"name": ORGANIZATIONS_TOOL,
                "description": "List organizations available to the authenticated user. Choose an organization ID before invoking a product tool.",
                "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                "annotations": {"readOnlyHint": True, "destructiveHint": False,
                                "idempotentHint": True, "openWorldHint": False}}

    @staticmethod
    def _tenant_descriptor(tool):
        # Wrap rather than alter arbitrary product schemas. The tenant selector
        # never enters business arguments or overrides product authorization.
        return {**tool, "inputSchema": {"type": "object", "properties": {
            "organization_id": {"type": "string", "pattern": IDENTIFIER.pattern.replace(r"\Z", "$"),
                                "description": "ID from badana_list_organizations"},
            "arguments": tool["inputSchema"]}, "required": ["organization_id", "arguments"],
            "additionalProperties": False}}

    def _is_discovery(self, token):
        # Distinct opaque credential namespace; never accept an ingress JWT.
        return (self._discovery_token_sha256 is not None
                and re.fullmatch(r"bd-discovery-v1\.[A-Za-z0-9_-]{43}", token) is not None
                and hmac.compare_digest(hashlib.sha256(token.encode("ascii")).hexdigest(),
                                        self._discovery_token_sha256))

    async def authenticate_mcp(self, token):
        if not self._is_discovery(token):
            await super().authenticate_mcp(token)

    async def mcp_list_tools(self, req, token):
        if self._is_discovery(token):
            if req.header("x-organization-id") is not None:
                raise Forbidden()
            return safe_result([self._organization_descriptor()] +
                               [self._tenant_descriptor(t.descriptor()) for t in self.sdk.registry.all()],
                               self.sdk.max_bytes)
        if not self.standard:
            return await super().mcp_list_tools(req, token)
        tools = await self.sdk.list_tools(token, organization=req.header("x-organization-id"))
        return safe_result([self._organization_descriptor()] +
                           [self._tenant_descriptor(tool) for tool in tools], self.sdk.max_bytes)

    async def mcp_call_tool(self, req, token, name, arguments):
        if self._is_discovery(token):
            raise Forbidden()
        if not self.standard:
            return await super().mcp_call_tool(req, token, name, arguments)
        if req.header("idempotency-key") is not None:
            raise InvalidInput()
        header_org = req.header("x-organization-id")
        if name == ORGANIZATIONS_TOOL:
            if arguments != {} or header_org is not None:
                raise InvalidInput()
            caps = await self.sdk.capabilities(token)
            return safe_result({"organizations": [{"id": o["id"], "name": o["name"]}
                                for o in caps["organizations"]]}, self.sdk.max_bytes)
        if not isinstance(arguments, dict) or set(arguments) != {"organization_id", "arguments"}:
            raise InvalidInput()
        org = identifier(arguments["organization_id"])
        if header_org is not None and header_org != org:
            raise Forbidden()
        tool = self.sdk.registry.get(name)
        if tool is None or not tool.read_only:
            raise Forbidden()
        return await self.sdk.call_tool(token, name, arguments["arguments"],
                                         organization=org, request=req.header("x-request-id"))

    def registration_plan(self, upstream_url):
        """Local operator plan; no registration, credentials or network calls."""
        if not self.standard:
            raise ValueError("Registration plan requires the standard OBO profile")
        https_url(upstream_url)
        url = urlsplit(upstream_url)
        if url.path != self.sdk.config.mcp_path or url.netloc.lower() not in self.allowed_hosts:
            raise ValueError("Upstream must match the private MCP path and allowed Host")
        c = self.sdk.config
        return safe_result({"sdk_version": self.sdk.manifest()["sdk_version"],
            "upstream_url": upstream_url, "egress_auth_mode": "obo_exchange",
            "target_audience": c.audience, "scopes": [c.access_scope],
            "issuer": self.sdk.user_verifier.config.issuer,
            "exchange_client": next(iter(self.sdk.user_verifier.config.allowed_clients)),
            "discovery_auth": "metadata_only_bearer" if self._discovery_token_sha256 else "delegated_user_only",
            "tools": [self._organization_descriptor()] +
                     [self._tenant_descriptor(t.descriptor()) for t in self.sdk.registry.all()]},
            self.sdk.max_bytes)
