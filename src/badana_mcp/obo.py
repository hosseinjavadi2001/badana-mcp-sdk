"""Explicit private, read-only transport for standard Keycloak OBO.

Not a fallback for the signed DanaPol profile. Use a dedicated TLS listener
reachable only from the actual gateway proxy; never trust forwarded client IPs.
No machine discovery, public manifest, control plane or writes in this mode.
"""
import ipaddress

from .asgi import _ASGITransport, response
from .errors import AuthenticationError
from .core import BadanaSDK
from .auth import JWTVerifier

# Explicit private address ranges, excluding loopback, link-local and arbitrary
# public ranges. IP membership supplements, not replaces, product JWT auth.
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
                 request_timeout=30, max_concurrency=64):
        if not isinstance(sdk, BadanaSDK) or not isinstance(sdk.user_verifier, JWTVerifier):
            raise ValueError("A configured JWT verifier is required")
        if not sdk.config.requires_organization:
            raise ValueError("Workspace/organization scope is required")
        if sdk.control_adapter is not None or sdk.control_verifier is not None:
            raise ValueError("OBO read-only profile does not support control operations")
        if not sdk.registry.all() or any(not tool.read_only for tool in sdk.registry.all()):
            raise ValueError("OBO profile requires read-only tools")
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
