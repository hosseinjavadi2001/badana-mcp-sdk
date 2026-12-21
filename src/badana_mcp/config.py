"""No framework, global environment, or deployment-specific defaults."""
from dataclasses import dataclass
import re
from urllib.parse import urlsplit

SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{0,49}\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
TOOL_NAME = re.compile(r"[A-Za-z0-9_.-]{1,128}\Z")


def https_url(value: str) -> str:
    if not isinstance(value, str) or not value.isascii() or any(c.isspace() or ord(c) < 33 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValueError("Expected HTTPS URL")
    p = urlsplit(value)
    if p.scheme != "https" or not p.hostname or p.username is not None or p.password is not None or p.query or p.fragment:
        raise ValueError("Expected HTTPS URL without credentials, query or fragment")
    if p.port == 0:
        raise ValueError("Invalid port")
    return value


def nonempty(value: str, limit: int = 255) -> bool:
    return isinstance(value, str) and 0 < len(value) <= limit and value.strip() == value and bool(value)


def path(value: str) -> str:
    if (not isinstance(value, str) or not re.fullmatch(r"/[A-Za-z0-9_./~-]*", value)
            or "//" in value or {".", ".."} & set(value.split("/"))):
        raise ValueError("Expected a safe service-relative path")
    return value


@dataclass(frozen=True)
class ProductConfig:
    product_slug: str
    product_name: str
    service_slug: str
    requires_organization: bool = True
    mcp_path: str = "/mcp"
    capabilities_path: str = "/api/mcp/capabilities/"
    auth_profile: str = "signed"

    def __post_init__(self):
        if not SLUG.fullmatch(self.product_slug) or not SLUG.fullmatch(self.service_slug):
            raise ValueError("Invalid product or service slug")
        if not nonempty(self.product_name, 200) or type(self.requires_organization) is not bool:
            raise ValueError("Invalid product metadata")
        if self.auth_profile not in ("signed", "obo") or (self.auth_profile == "obo" and not self.requires_organization):
            raise ValueError("Invalid authorization profile")
        routes = [path(self.mcp_path), path(self.capabilities_path), "/health/ready", "/health/live",
                  "/api/mcp/manifest/", "/api/badana/v1/catalog/", "/api/badana/v1/provisioning/"]
        if len(set(routes)) != len(routes):
            raise ValueError("Routes must be distinct")

    @property
    def audience(self) -> str:
        return self.service_slug + "-api"

    @property
    def access_scope(self) -> str:
        return self.audience if self.auth_profile == "obo" else self.service_slug + ":access"

    @property
    def control_audience(self) -> str:
        return self.service_slug + "-control"

    @property
    def control_scope(self) -> str:
        return self.service_slug + ":control"


@dataclass(frozen=True)
class JWTConfig:
    issuer: str
    jwks_url: str
    audience: str
    allowed_clients: frozenset[str]
    required_scope: str
    allowed_subjects: frozenset[str] | None = None
    max_lifetime: int = 300
    clock_skew: int = 5
    jwks_ttl: int = 300
    refresh_interval: int = 10

    def __post_init__(self):
        https_url(self.issuer)
        https_url(self.jwks_url)
        if self.issuer.endswith("/") or not nonempty(self.audience) or not nonempty(self.required_scope):
            raise ValueError("Invalid issuer, audience or scope")
        if any(c.isspace() for c in self.required_scope):
            raise ValueError("One required scope is expected")
        if isinstance(self.allowed_clients, str):
            raise ValueError("Expected a set of client IDs")
        clients = frozenset(self.allowed_clients)
        if not clients or not all(nonempty(x) for x in clients):
            raise ValueError("An explicit client allowlist is required")
        object.__setattr__(self, "allowed_clients", clients)
        if self.allowed_subjects is not None:
            if isinstance(self.allowed_subjects, str):
                raise ValueError("Expected a set of subjects")
            subjects = frozenset(self.allowed_subjects)
            if not subjects or not all(nonempty(x) for x in subjects):
                raise ValueError("Invalid subject allowlist")
            object.__setattr__(self, "allowed_subjects", subjects)
        for value, low, high in [(self.max_lifetime, 1, 3600), (self.clock_skew, 0, 30),
                                 (self.jwks_ttl, 1, 3600), (self.refresh_interval, 1, 300)]:
            if type(value) is not int or not low <= value <= high:
                raise ValueError("Invalid time limits")

    @classmethod
    def keycloak(cls, *, issuer: str, **kwargs):
        return cls(issuer=issuer, jwks_url=issuer + "/protocol/openid-connect/certs", **kwargs)
