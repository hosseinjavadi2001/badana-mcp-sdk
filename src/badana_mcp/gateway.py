"""Pinned Gateway request authentication, independent of user JWT and access policy."""
import hashlib
import hmac
import json
from time import time
from urllib.parse import urlsplit

import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from .config import https_url
from .errors import AuthenticationError

HEADER = "x-badana-gateway-proof"
TYPE = "badana-gateway-proof+jwt"
BOUND_HEADERS = ("authorization", "x-organization-id", "x-request-id",
                 "idempotency-key", "content-type", "mcp-protocol-version")
MAX_AGE = 30


def digest(data):
    return hashlib.sha256(data).hexdigest()


def headers_digest(header):
    return digest(json.dumps([header(name) or "" for name in BOUND_HEADERS],
                             ensure_ascii=True, separators=(",", ":")).encode())


class GatewayProofVerifier:
    """Only configured keys can attest requests; never fetch keys from a JWT.

    Multiple public keys support staged rotation. Audience is the exact public
    HTTPS origin of this product, configured out of band, not the Host header.
    """
    def __init__(self, *, issuer, audience, public_keys):
        https_url(issuer)
        https_url(audience)
        if urlsplit(audience).path or issuer.endswith("/"):
            raise ValueError("Invalid gateway issuer or product origin")
        if isinstance(public_keys, (str, bytes)):
            public_keys = (public_keys,)
        keys = []
        for pem in public_keys:
            key = serialization.load_pem_public_key(pem.replace("\\n", "\n").encode() if isinstance(pem, str) else pem)
            if not isinstance(key, rsa.RSAPublicKey) or not 2048 <= key.key_size <= 8192:
                raise ValueError("Expected RSA public key")
            keys.append(key)
        if not 1 <= len(keys) <= 3:
            raise ValueError("Configure one to three trusted gateway public keys")
        self.issuer, self.audience, self.keys = issuer, audience, tuple(keys)

    def verify(self, proof, *, method, target, header):
        try:
            if not isinstance(proof, str) or not proof.isascii() or not 1 <= len(proof) <= 8192:
                raise AuthenticationError()
            metadata = jwt.get_unverified_header(proof)
            if metadata.get("alg") != "RS256" or metadata.get("typ") != TYPE or set(metadata) - {"alg", "typ"}:
                raise AuthenticationError()
            claims = None
            for key in self.keys:
                try:
                    claims = jwt.decode(proof, key, algorithms=["RS256"], issuer=self.issuer,
                        audience=self.audience, leeway=2,
                        options={"require":["iss","aud","iat","exp","method","target","headers","body"],
                                 "strict_aud":True})
                    break
                except jwt.PyJWTError:
                    continue
            if (claims is None or type(claims["iat"]) is not int or type(claims["exp"]) is not int
                    or not 0 < claims["exp"] - claims["iat"] <= MAX_AGE
                    or claims["exp"] <= time()
                    or claims["method"] != method or claims["target"] != target
                    or not isinstance(claims["headers"], str)
                    or not hmac.compare_digest(claims["headers"], headers_digest(header))
                    or not isinstance(claims["body"], str) or len(claims["body"]) != 64
                    or any(c not in "0123456789abcdef" for c in claims["body"])):
                raise AuthenticationError()
            return claims["body"]
        except (jwt.PyJWTError, ValueError, TypeError, KeyError, UnicodeError, RecursionError) as exc:
            raise AuthenticationError() from exc

    @staticmethod
    def verify_body(expected, body):
        if not hmac.compare_digest(expected, digest(body)):
            raise AuthenticationError()
