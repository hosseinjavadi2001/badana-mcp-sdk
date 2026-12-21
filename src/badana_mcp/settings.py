"""Explicit, optional environment loading; the core never reads global settings."""
from dataclasses import dataclass
from collections.abc import Mapping
import os

from .config import JWTConfig, ProductConfig


def required(env, key):
    value = env.get(key)
    if not isinstance(value,str) or not value.strip() or value != value.strip():
        raise ValueError("Missing or invalid configuration: " + key)
    return value


def boolean(env, key, default):
    value = env.get(key)
    if value is None:
        return default
    if value.lower() in ("true","1"):
        return True
    if value.lower() in ("false","0"):
        return False
    raise ValueError("Invalid boolean: " + key)


def collection(env,key):
    values = tuple(x.strip() for x in required(env,key).split(","))
    if not all(values) or len(set(values)) != len(values):
        raise ValueError("Invalid list: " + key)
    return values


def jwt_config(env,product,*,control=False):
    issuer = required(env,"BADANA_OIDC_ISSUER")
    options = dict(issuer=issuer,audience=product.control_audience if control else product.audience,
                   required_scope=product.control_scope if control else product.access_scope,
                   allowed_clients=frozenset(collection(env,"BADANA_CONTROL_CLIENTS" if control else "BADANA_MCP_ALLOWED_CLIENTS")),
                   allowed_subjects=frozenset(collection(env,"BADANA_CONTROL_SUBJECTS")) if control else None)
    if "BADANA_JWKS_URL" in env:
        return JWTConfig(jwks_url=required(env,"BADANA_JWKS_URL"),**options)
    return JWTConfig.keycloak(**options)


@dataclass(frozen=True)
class SDKSettings:
    product: ProductConfig
    user_jwt: JWTConfig
    control_jwt: JWTConfig | None
    allowed_hosts: tuple[str,...]

    @classmethod
    def from_env(cls, env: Mapping[str,str] | None = None):
        env = os.environ if env is None else env
        product = ProductConfig(required(env,"BADANA_PRODUCT_SLUG"),required(env,"BADANA_PRODUCT_NAME"),
                                required(env,"BADANA_SERVICE_SLUG"),
                                requires_organization=boolean(env,"BADANA_REQUIRES_ORGANIZATION",True))
        return cls(product,jwt_config(env,product),
                   jwt_config(env,product,control=True) if boolean(env,"BADANA_CONTROL_ENABLED",False) else None,
                   collection(env,"BADANA_ALLOWED_HOSTS"))

@dataclass(frozen=True)
class OBOSettings:
    """Explicit product configuration for the standard private read-only gateway."""
    product: ProductConfig
    user_jwt: JWTConfig
    allowed_hosts: tuple[str, ...]
    trusted_gateway_peers: tuple[str, ...]
    discovery_token_sha256: str | None = None

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None):
        env = os.environ if env is None else env
        if boolean(env, "BADANA_CONTROL_ENABLED", False) or boolean(env, "BADANA_BACKEND_ALLOW_WRITES", False):
            raise ValueError("OBO does not support control or writes")
        if not boolean(env, "BADANA_REQUIRES_ORGANIZATION", True):
            raise ValueError("OBO requires organization selection")
        product = ProductConfig(required(env, "BADANA_PRODUCT_SLUG"), required(env, "BADANA_PRODUCT_NAME"),
                                required(env, "BADANA_SERVICE_SLUG"), auth_profile="obo")
        issuer = required(env, "BADANA_OIDC_ISSUER")
        client = required(env, "BADANA_OBO_EXCHANGE_CLIENT")
        if "," in client or "*" in client or any(ch.isspace() for ch in client):
            raise ValueError("One exact exchange client required")
        jwt = JWTConfig.keycloak(issuer=issuer, audience=product.audience,
                                 required_scope=product.access_scope,
                                 allowed_clients=frozenset({client}))
        if "BADANA_JWKS_URL" in env and env["BADANA_JWKS_URL"] != jwt.jwks_url:
            raise ValueError("OBO JWKS must match the configured Keycloak issuer")
        digest = env.get("BADANA_OBO_DISCOVERY_TOKEN_SHA256")
        if digest is not None:
            import re
            if not re.fullmatch(r"[a-f0-9]{64}", digest):
                raise ValueError("Invalid discovery token digest")
        return cls(product, jwt, collection(env, "BADANA_ALLOWED_HOSTS"),
                   collection(env, "BADANA_OBO_GATEWAY_PEERS"), digest)

    def build_sdk(self, adapter):
        from .auth import JWTVerifier
        from .core import BadanaSDK
        return BadanaSDK(self.product, adapter, JWTVerifier(self.user_jwt))

    def application(self, sdk):
        from .obo import OBOReadOnlyApplication
        if sdk.config != self.product or sdk.user_verifier.config != self.user_jwt:
            raise ValueError("SDK and OBO settings do not match")
        return OBOReadOnlyApplication(sdk, allowed_hosts=self.allowed_hosts,
                                      trusted_gateway_peers=self.trusted_gateway_peers,
                                      discovery_token_sha256=self.discovery_token_sha256)
