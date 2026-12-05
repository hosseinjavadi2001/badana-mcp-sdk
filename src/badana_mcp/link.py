"""Authenticated product-initiated DanaPol handoff.

Only a product backend calls these methods after verifying its own session.
The OAuth client ID is public; product_secret is a distinct, server-only trust
credential. No user passwords, product JWTs or access tokens are transferred.
"""
from dataclasses import dataclass, field
import re
from urllib.parse import urlsplit

import httpx

from .errors import AuthenticationError, Forbidden, InvalidInput, Unavailable

_CLIENT = re.compile(r"danapol-app-[0-9a-f]{32}\Z")
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_STATE = re.compile(r"[A-Za-z0-9._~-]{32,128}\Z")


def _https(value, *, origin=False):
    if not isinstance(value, str) or not value.isascii() or re.search(r"[\s\x00-\x1f\x7f\\%]", value):
        raise InvalidInput()
    try:
        p = urlsplit(value)
        port = p.port
        if (p.scheme != "https" or not p.hostname or p.username is not None or p.password is not None
                or p.query or p.fragment or (origin and p.path) or port == 0):
            raise ValueError
        authority = f"[{p.hostname}]" if ":" in p.hostname else p.hostname
        if port is not None and port != 443:
            authority += f":{port}"
        if value != "https://" + authority + p.path:
            raise ValueError
    except (ValueError, TypeError):
        raise InvalidInput() from None
    return value


def _text(value, maximum, *, empty=False):
    if (not isinstance(value, str) or len(value) > maximum or (not value and not empty)
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise InvalidInput()
    return value


@dataclass(frozen=True)
class ProductLinkClient:
    origin: str
    client_id: str
    product_secret: str = field(repr=False)
    timeout: float = 10

    def __post_init__(self):
        _https(self.origin, origin=True)
        if (not isinstance(self.client_id, str) or not _CLIENT.fullmatch(self.client_id)
                or not isinstance(self.product_secret, str) or not _OPAQUE.fullmatch(self.product_secret)
                or not isinstance(self.timeout, (float, int)) or not 0 < self.timeout <= 30):
            raise InvalidInput()

    def _post(self, path, body):
        # Constant paths and exact HTTPS origin; never follow redirects carrying
        # credentials. The caller must not log errors or upstream bodies.
        try:
            with httpx.Client(timeout=self.timeout, follow_redirects=False, trust_env=False,
                              auth=(self.client_id, self.product_secret)) as client:
                if path not in {"bootstrap","manifest","start","complete","bind-mobile"}:
                    raise InvalidInput()
                with client.stream("POST",self.origin + "/connect/v1/" + path + "/",json=body,
                                   headers={"Accept":"application/json"}) as response:
                    if response.status_code == 401:
                        raise AuthenticationError()
                    if response.status_code == 403:
                        raise Forbidden()
                    if response.status_code == 400:
                        raise InvalidInput()
                    if response.status_code not in (200,201):
                        raise Unavailable()
                    raw=bytearray()
                    for chunk in response.iter_bytes():
                        raw.extend(chunk)
                        if len(raw)>262144:
                            raise Unavailable()
                    from .jsonutil import strict_loads
                    result=strict_loads(raw)
                    if not isinstance(result,dict):
                        raise Unavailable()
                    return result
        except (httpx.HTTPError, ValueError, UnicodeError):
            raise Unavailable() from None

    def bootstrap(self):
        """Fetch authenticated, provider-scoped public connection metadata."""
        return self._post("bootstrap",{})

    def sync_manifest(self):
        """Trigger trusted-origin discovery; new/changed tools stay inactive."""
        result = self._post("manifest", {})
        if (not isinstance(result.get("service"), str) or type(result.get("active")) is not bool
                or any(not isinstance(result.get(k), list) or not all(isinstance(v, str) for v in result[k])
                       for k in ("added", "changed", "removed"))):
            raise Unavailable()
        return result

    def start(self, *, local_subject, redirect_uri, state, code_challenge, display_name="", mobile=None):
        """Create a short-lived browser handoff for an already authenticated local user.

        The application must generate and persist its own one-time OAuth state
        and S256 verifier bound to that user, before calling this method.
        """
        _text(local_subject, 255)
        if any(c.isspace() for c in local_subject):
            raise InvalidInput()
        if mobile is not None:
            _text(mobile, 40)
        _text(display_name, 200, empty=True)
        _https(redirect_uri)
        if (not isinstance(state, str) or not _STATE.fullmatch(state)
                or not isinstance(code_challenge, str) or not _OPAQUE.fullmatch(code_challenge)):
            raise InvalidInput()
        body={"local_subject":local_subject,"display_name":display_name,
              "redirect_uri":redirect_uri,"state":state,"code_challenge":code_challenge}
        if mobile is not None:
            body["mobile"]=mobile
        result=self._post("start",body)
        url = result.get("handoff_url")
        prefix = self.origin + "/connect/handoff/#"
        if not isinstance(url, str) or not url.startswith(prefix) or not _OPAQUE.fullmatch(url[len(prefix):]):
            raise Unavailable()
        return url

    def complete(self, *, local_subject, state, keycloak_subject, issuer):
        """Verify the broker's exact federated subject before persisting a local link.

        Call only after checking the Keycloak access token (issuer, audience,
        client, scope, signature, expiry) and consuming the local OAuth state.
        """
        _text(local_subject, 255)
        if any(c.isspace() for c in local_subject):
            raise InvalidInput()
        _text(keycloak_subject, 255)
        _https(issuer)
        if not isinstance(state, str) or not _STATE.fullmatch(state):
            raise InvalidInput()
        result = self._post("complete", {"local_subject":local_subject, "state":state,
                                         "keycloak_subject":keycloak_subject})
        if (result.get("issuer") != issuer or result.get("subject") != keycloak_subject
                or result.get("status") != "linked"):
            raise Unavailable()
        return keycloak_subject


    def bind_existing_mobile(self, *, local_subject, mobile, keycloak_subject):
        """Backfill an already linked account using authenticated backend data.

        This does not create a new identity, issue a token or grant permissions.
        The gateway verifies that the local/central subject pair already exists.
        """
        _text(local_subject, 255)
        if any(c.isspace() for c in local_subject):
            raise InvalidInput()
        _text(mobile, 40)
        _text(keycloak_subject, 255)
        result = self._post("bind-mobile", {"local_subject":local_subject,
                            "mobile":mobile, "keycloak_subject":keycloak_subject})
        if result.get("status") != "bound":
            raise Unavailable()
        return True
