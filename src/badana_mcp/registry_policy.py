"""Operator-side reference policy for approved MCP Registry providers.

This is not a network proxy, IdP admin client, or permission grant. The
Gateway control plane must load approval records from its trusted admin-only
store for each decision, not from product-supplied metadata. A mutable
Registry entry is compared against that approval. Actual OBO, DNS/IP-pinned
SSRF checks, TLS validation and per-user product authorization still apply.
"""
from dataclasses import dataclass
import ipaddress
import re
from urllib.parse import urlsplit


_SLUG = re.compile(r"[a-z][a-z0-9]*(?:-[a-z0-9]+)*\Z")
_TOOL = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def _endpoint(value: str) -> str:
    if not isinstance(value, str) or len(value) > 1024 or any(
        c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value
    ):
        raise ValueError("Invalid endpoint")
    p = urlsplit(value)
    host = p.hostname
    if (
        p.scheme != "https" or not host or p.username is not None
        or p.password is not None or p.query or p.fragment
        or p.path != "/mcp" or p.netloc not in (host, f"{host}:{p.port}")
        or p.port == 0 or len(host) > 253
        or not all(_HOST_LABEL.fullmatch(label) for label in host.split("."))
    ):
        raise ValueError("Expected exact HTTPS MCP endpoint")
    if host in {"localhost", "metadata", "metadata.google.internal"} or host.endswith(".localhost"):
        raise ValueError("Reserved destination")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("Use an explicitly approved DNS hostname, not a literal IP")
    return host


@dataclass(frozen=True)
class ApprovedProduct:
    """Immutable operator-approved binding, not a public registration request."""

    slug: str
    upstream: str
    read_tools: tuple[str, ...]

    def __post_init__(self):
        if not isinstance(self.slug, str) or len(self.slug) > 63 or not _SLUG.fullmatch(self.slug):
            raise ValueError("Invalid provider slug")
        _endpoint(self.upstream)
        if (
            not isinstance(self.read_tools, tuple) or not 1 <= len(self.read_tools) <= 512
            or any(not isinstance(tool, str) or not _TOOL.fullmatch(tool) for tool in self.read_tools)
            or len(set(self.read_tools)) != len(self.read_tools)
        ):
            raise ValueError("An explicit unique read-only tool inventory is required")

    @property
    def path(self) -> str:
        return "/" + self.slug

    @property
    def audience(self) -> str:
        return self.slug + "-api"

    @property
    def hostname(self) -> str:
        return _endpoint(self.upstream)


@dataclass(frozen=True)
class RegistryRoute:
    path: str
    upstream: str
    egress_mode: str
    audience: str
    scopes: tuple[str, ...]
    enabled: bool


def approve_route(approved: ApprovedProduct, route: RegistryRoute, *, tool: str | None = None) -> ApprovedProduct:
    """Fail closed on route drift; this is endpoint admission, not user ACL.

    Caller must retrieve the unique, currently active approval by route path,
    and must independently verify a user's real product authorization per
    invocation. Never call this with a self-declared product approval.
    """
    if (
        route.enabled is not True or route.path != approved.path
        or route.upstream != approved.upstream
        or route.egress_mode != "obo_exchange"
        or route.audience != approved.audience
        or route.scopes != (approved.audience,)
        or (tool is not None and tool not in approved.read_tools)
    ):
        raise PermissionError("Provider route does not match approved binding")
    return approved
