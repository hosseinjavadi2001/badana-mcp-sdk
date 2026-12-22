import pytest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from badana_mcp.phone_link import normalize_mobile, pushed_phone_authorization
from badana_mcp import InvalidInput, Unavailable


def test_normalization():
    assert normalize_mobile("+989121234567") == "09121234567"
    assert normalize_mobile("۰۹۱۲۱۲۳۴۵۶۷") == "09121234567"
    for value in (None, "0912", "09121234567x", "0912 1234567"):
        with pytest.raises(InvalidInput):
            normalize_mobile(value)


def test_authenticated_par_opaque_browser_url():
    reply = Mock(status_code=201)
    reply.json.return_value = {"request_uri": "urn:ietf:params:oauth:request_uri:test-1", "expires_in": 60}
    with patch("badana_mcp.phone_link.httpx.Client") as factory:
        factory.return_value.__enter__.return_value.post.return_value = reply
        kwargs = dict(issuer="https://id.example/realms/test", client_id="product", client_secret="secret",
                      redirect_uri="https://product.example/profile", mobile="09121234567", state="a"*43,
                      code_challenge="b"*43)
        url = pushed_phone_authorization(**kwargs)
        assert parse_qs(urlsplit(url).query) == {"client_id": ["product"], "request_uri": ["urn:ietf:params:oauth:request_uri:test-1"]}
        sent = factory.return_value.__enter__.return_value.post.call_args.kwargs["data"]
        assert sent["login_hint"] == kwargs["mobile"] and sent["prompt"] == "login" and sent["client_secret"] == "secret"
        assert factory.call_args.kwargs["follow_redirects"] is False
        for invalid in ("https://attacker.example", None):
            reply.json.return_value["request_uri"] = invalid
            with pytest.raises(Unavailable):
                pushed_phone_authorization(**kwargs)


async def test_verified_mobile_matches_signed_claim(demo):
    from badana_mcp import AuthenticationError
    sdk, _, _, token = demo
    # The verifier configured for the demo audience is used directly here.
    verifier = sdk.user_verifier
    good = {"phone_number": "+989121234567", "phone_number_verified": True}
    assert (await verifier.verify(token(**good), expected_mobile="09121234567")).identity.subject == "alice"
    for claims in ({}, {"phone_number": "09121234567", "phone_number_verified": "true"},
                   {"phone_number": "09121234568", "phone_number_verified": True}):
        with pytest.raises(AuthenticationError):
            await verifier.verify(token(**claims), expected_mobile="09121234567")
