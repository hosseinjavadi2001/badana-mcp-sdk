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
