"""Confidential product account linking using pushed authorization requests."""
import re
from urllib.parse import urlencode, urlsplit

import httpx

from .errors import InvalidInput, Unavailable

_DIGITS = str.maketrans("۰۱۲۳۴۵۶۷۸۹٠١٢٣٤٥٦٧٨٩", "01234567890123456789")
_REQUEST_URI = re.compile(r"urn:ietf:params:oauth:request_uri:[A-Za-z0-9._~:-]{1,512}\Z")


def normalize_mobile(value: str) -> str:
    """Canonical Iranian mobile, matching the SMS authenticator."""
    if not isinstance(value, str) or len(value) > 24:
        raise InvalidInput()
    value = value.strip().translate(_DIGITS)
    if value.startswith("+98"):
        value = "0" + value[3:]
    if not re.fullmatch(r"09[0-9]{9}", value):
        raise InvalidInput()
    return value


def _https(value: str) -> str:
    parsed = urlsplit(value)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or any(c.isspace() for c in value)):
        raise InvalidInput()
    return value


def pushed_phone_authorization(*, issuer: str, client_id: str, client_secret: str,
                               redirect_uri: str, mobile: str, state: str,
                               code_challenge: str) -> str:
    """Send phone only in authenticated backchannel PAR; return opaque browser URL.
    The IdP must require PAR for this confidential product client and lock login_hint.
    No unprotected authorization request fallback is allowed.
    """
    _https(issuer)
    _https(redirect_uri)
    if issuer.endswith("/") or not client_id or not client_secret:
        raise InvalidInput()
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,128}", state) or not re.fullmatch(r"[A-Za-z0-9_-]{43}", code_challenge):
        raise InvalidInput()
    mobile = normalize_mobile(mobile)
    prefix = issuer + "/protocol/openid-connect"
    try:
        with httpx.Client(timeout=15, follow_redirects=False, trust_env=False) as http:
            response = http.post(prefix + "/ext/par/request",
                data={"client_id": client_id, "client_secret": client_secret,
                      "response_type": "code", "redirect_uri": redirect_uri,
                      "scope": "openid", "state": state, "code_challenge": code_challenge,
                      "code_challenge_method": "S256", "prompt": "login", "login_hint": mobile})
            if response.status_code != 201:
                raise Unavailable()
            result = response.json()
            uri = result["request_uri"]
            expires = result["expires_in"]
            if not isinstance(uri, str) or not _REQUEST_URI.fullmatch(uri) or type(expires) is not int or not 1 <= expires <= 600:
                raise Unavailable()
    except (httpx.HTTPError, ValueError, TypeError, KeyError) as exc:
        raise Unavailable() from exc
    return prefix + "/auth?" + urlencode({"client_id": client_id, "request_uri": uri})
