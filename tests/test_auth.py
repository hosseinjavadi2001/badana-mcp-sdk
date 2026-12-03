import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from badana_mcp import AuthenticationError, JWTVerifier, JWTConfig
from conftest import ISSUER, GATEWAY, jwk


async def test_signature_claims_and_exclusive_audience(demo):
    sdk,_,_,token = demo
    principal = await sdk.authenticate(token())
    assert principal.identity.subject == "alice"
    now = int(time.time())
    for claims in [
        {"aud":"other"},{"aud":[sdk.config.audience,"account"]},{"iss":"https://other.example"},
        {"azp":"unexpected"},{"typ":"ID"},{"scope":"openid"},{"sub":""},
        {"exp":now-60},{"iat":now+120},{"exp":now+3601},{"iat":str(now)},
        {"sub":"machine-subject"},
    ]:
        with pytest.raises(AuthenticationError):
            await sdk.authenticate(token(**claims))
    parts = token().split(".")
    parts[2] = ("A" if parts[2][0] != "A" else "B") + parts[2][1:]
    with pytest.raises(AuthenticationError):
        await sdk.authenticate(".".join(parts))
    with pytest.raises(AuthenticationError):
        await sdk.authenticate(jwt.encode({"sub":"alice"},"x"*32,algorithm="HS256",headers={"kid":"key1"}))


async def test_key_rotation_and_fail_closed(signing_key):
    second = rsa.generate_private_key(public_exponent=65537,key_size=2048)
    keys = [jwk(signing_key)]
    calls = 0
    broken = False
    async def loader():
        nonlocal calls
        calls += 1
        if broken:
            raise OSError("down")
        return {"keys":keys}
    verifier = JWTVerifier(JWTConfig.keycloak(issuer=ISSUER,audience="demo-api",
        required_scope="demo:access",allowed_clients={GATEWAY}),loader=loader)
    def sign(key,kid):
        now=int(time.time())
        return jwt.encode({"iss":ISSUER,"aud":"demo-api","sub":"alice","azp":GATEWAY,
                 "typ":"Bearer","scope":"demo:access","iat":now,"exp":now+60},
                 key,algorithm="RS256",headers={"kid":kid})
    await verifier.verify(sign(signing_key,"key1"))
    await verifier.verify(sign(signing_key,"key1"))
    assert calls == 1
    keys = [jwk(second,"key2")]
    with pytest.raises(AuthenticationError):
        await verifier.verify(sign(second,"key2"))
    assert calls == 1
    verifier._last_attempt = float("-inf")
    await verifier.verify(sign(second,"key2"))
    assert calls == 2
    with pytest.raises(AuthenticationError):
        await verifier.verify(sign(signing_key,"key1"))
    verifier._expires = 0
    verifier._last_attempt = float("-inf")
    broken = True
    with pytest.raises(AuthenticationError):
        await verifier.verify(sign(second,"key2"))


async def test_control_token_separation(demo):
    sdk,_,_,token = demo
    assert (await sdk.authenticate(token(machine=True),control=True)).identity.subject == "machine-subject"
    for value,control in [(token(machine=True),False),(token(),True),
                          (token(machine=True,sub="wrong-machine"),True),
                          (token(machine=True,aud=[sdk.config.control_audience,"account"]),True)]:
        with pytest.raises(AuthenticationError):
            await sdk.authenticate(value,control=control)
