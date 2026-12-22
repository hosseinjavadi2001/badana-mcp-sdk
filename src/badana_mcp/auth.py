"""RS256 JWT verification and bounded JWKS caching with rotation support."""
import asyncio
import base64
from time import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from time import monotonic

import httpx
import jwt

from .config import JWTConfig, nonempty
from .errors import AuthenticationError
from .jsonutil import strict_loads
from .phone_link import normalize_mobile
from .errors import InvalidInput

MAX_JWKS_BYTES = 256 * 1024
MAX_TOKEN_BYTES = 16384
JWKSLoader = Callable[[], Awaitable[dict]]


@dataclass(frozen=True)
class Identity:
    issuer: str
    subject: str


@dataclass(frozen=True)
class Principal:
    identity: Identity
    client_id: str
    scopes: frozenset[str]
    expires_at: int


class JWTVerifier:
    def __init__(self, config: JWTConfig, *, loader: JWKSLoader | None = None):
        self.config = config
        self._loader = loader or self._fetch
        self._lock = asyncio.Lock()
        self._keys = {}
        self._expires = 0.0
        self._last_attempt = float("-inf")

    async def _fetch(self):
        async with asyncio.timeout(8):
            async with httpx.AsyncClient(timeout=5, follow_redirects=False, trust_env=False) as client:
                async with client.stream("GET", self.config.jwks_url,
                                         headers={"Accept": "application/json", "Accept-Encoding": "identity"}) as response:
                    response.raise_for_status()
                    if response.headers.get("content-encoding", "identity").lower() != "identity":
                        raise AuthenticationError()
                    data = bytearray()
                    async for chunk in response.aiter_bytes():
                        data.extend(chunk)
                        if len(data) > MAX_JWKS_BYTES:
                            raise AuthenticationError()
        return strict_loads(data)

    async def _key(self, kid):
        async with self._lock:
            now = monotonic()
            if now < self._expires and kid in self._keys:
                return self._keys[kid]
            if now - self._last_attempt < self.config.refresh_interval:
                raise AuthenticationError()
            self._last_attempt = now
            try:
                async with asyncio.timeout(8):
                    document = await self._loader()
                entries = document["keys"]
                if not isinstance(entries, list) or not 1 <= len(entries) <= 100:
                    raise AuthenticationError()
                keys = {}
                for entry in entries:
                    if not isinstance(entry, dict):
                        raise AuthenticationError()
                    if (entry.get("kty") != "RSA" or entry.get("use", "sig") != "sig"
                            or entry.get("alg", "RS256") != "RS256"
                            or ("key_ops" in entry and "verify" not in entry["key_ops"])):
                        continue
                    key_id = entry.get("kid")
                    if not nonempty(key_id) or key_id in keys or "d" in entry:
                        raise AuthenticationError()
                    key = jwt.PyJWK.from_dict(entry, algorithm="RS256").key
                    if not 2048 <= key.key_size <= 8192:
                        raise AuthenticationError()
                    keys[key_id] = key
                if not keys:
                    raise AuthenticationError()
                self._keys = keys
                self._expires = monotonic() + self.config.jwks_ttl
                if kid not in keys:
                    raise AuthenticationError()
                return keys[kid]
            except AuthenticationError:
                raise
            except (jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError, OSError, httpx.HTTPError, RecursionError) as exc:
                raise AuthenticationError() from exc

    async def verify(self, token: str, *, expected_mobile: str | None = None) -> Principal:
        c = self.config
        try:
            if not isinstance(token, str) or not token.isascii() or len(token) > MAX_TOKEN_BYTES:
                raise AuthenticationError()
            # Reject duplicate claim/header members before JOSE verification. Never
            # select issuer, key URL or algorithm from unverified token data.
            parts = token.split(".")
            if len(parts) != 3:
                raise AuthenticationError()
            for part in parts[:2]:
                value = strict_loads(base64.b64decode(part + "=" * (-len(part) % 4),
                                                     altchars=b"-_", validate=True))
                if not isinstance(value, dict):
                    raise AuthenticationError()
            header = jwt.get_unverified_header(token)
            kid = header.get("kid")
            if header.get("alg") != "RS256" or not nonempty(kid) or header.get("crit") or header.get("b64") is False:
                raise AuthenticationError()
            key = await self._key(kid)
            claims = jwt.decode(token, key, algorithms=["RS256"], issuer=c.issuer,
                                audience=c.audience, leeway=c.clock_skew,
                                options={"require": ["iss", "aud", "sub", "azp", "iat", "exp", "typ", "scope"]})
            sub, azp = claims["sub"], claims["azp"]
            if (claims["aud"] not in (c.audience, [c.audience]) or not nonempty(sub)
                    or not isinstance(azp, str) or azp not in c.allowed_clients
                    or claims["typ"] != "Bearer" or not isinstance(claims["scope"], str)
                    or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                    or claims["exp"] <= time()
                    or not 0 < claims["exp"] - claims["iat"] <= c.max_lifetime
                    or ("nbf" in claims and type(claims["nbf"]) is not int)
                    or (c.allowed_subjects is not None and sub not in c.allowed_subjects)):
                raise AuthenticationError()
            scopes = frozenset(claims["scope"].split())
            if c.required_scope not in scopes:
                raise AuthenticationError()
            if expected_mobile is not None:
                # Only trust the signed, client-scoped verified phone claims.
                if claims.get("phone_number_verified") is not True:
                    raise AuthenticationError()
                try:
                    if normalize_mobile(claims.get("phone_number")) != normalize_mobile(expected_mobile):
                        raise AuthenticationError()
                except InvalidInput as exc:
                    raise AuthenticationError() from exc
            return Principal(Identity(c.issuer, sub), azp, scopes, claims["exp"])
        except AuthenticationError:
            raise
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError) as exc:
            raise AuthenticationError() from exc
