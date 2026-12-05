import asyncio
import json
from unittest.mock import Mock,patch

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from badana_mcp import ManagedConnection,ConfigurationError,BadanaSDK,Unavailable,ProductConfig
from badana_mcp.managed import parse_configuration
from badana_mcp.gateway import GatewayProofVerifier

CID="danapol-app-"+"a"*32
SECRET="b"*43
ORIGIN="https://danapol.example"
PUBLIC="https://mcp.example/mcp"
KEY=rsa.generate_private_key(public_exponent=65537,key_size=2048)
PEM=KEY.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def doc():
    return {"version":"1","expires_in":60,"client_id":CID,
        "product":{"slug":"erp","name":"ERP"},
        "service":{"slug":"erp-main","audience":"erp-main-api","scope":"erp-main:access",
                   "requires_organization":True,"mcp_path":"/mcp","capabilities_path":"/api/mcp/capabilities/"},
        "origin":"https://erp.example","allowed_hosts":["erp.example"],
        "issuer":"https://auth.example/realms/test","resource":PUBLIC,
        "redirect_uri":"https://app.example/profile","allowed_clients":[PUBLIC],
        "proof_issuer":PUBLIC,"public_keys":[PEM],"login_ready":True}


def test_missing_and_invalid_fields_aggregated():
    with pytest.raises(ConfigurationError) as e:
        ManagedConnection.from_env({})
    assert set(e.value.problems)=={"DANAPOL_URL","DANAPOL_CLIENT_ID","DANAPOL_CLIENT_SECRET"}
    with pytest.raises(ConfigurationError) as e:
        parse_configuration(doc()|{"origin":"http://evil.example","client_id":"wrong",
            "public_keys":["invalid"],"allowed_clients":["other"]},CID)
    assert set(e.value.problems)=={"version/client_id","origin/allowed_hosts",
                                  "issuer/resource/redirect_uri/allowed_clients","proof_issuer/public_keys"}


def test_provider_identity_and_cached_rotation():
    with pytest.raises(ConfigurationError):
        parse_configuration(doc(),CID,ProductConfig("other","Other","other"))
    connection=ManagedConnection(ORIGIN,CID,SECRET)
    with patch.object(type(connection.client),"bootstrap",return_value=doc()) as boot:
        first=connection.configuration()
        assert connection.configuration() is first
        boot.assert_called_once()
        key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
        second=key.public_key().public_bytes(serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo).decode()
        boot.return_value=doc()|{"public_keys":[PEM,second]}
        connection._expires=0
        updated=connection.configuration()
        assert updated.public_keys==(PEM,second)
        assert len(updated.gateway_verifier().keys)==2
        boot.side_effect=Unavailable()
        connection._expires=0
        with pytest.raises(Unavailable):
            connection.configuration()
        with pytest.raises(Unavailable):
            connection.configuration()
        assert boot.call_count==3


@pytest.mark.asyncio
async def test_lazy_asgi_fail_closed_and_recovers():
    conn=ManagedConnection(ORIGIN,CID,SECRET)
    adapter=Mock()
    async def ready(): return True
    adapter.ready=ready
    app=conn.application(lambda c: BadanaSDK(c.product,adapter,c.verifier()))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://erp.example") as http:
        with patch.object(type(conn.client),"bootstrap",side_effect=Unavailable()) as boot:
            assert (await http.get("/health/live")).status_code==200
            boot.assert_not_called()
            assert (await http.get("/health/ready")).status_code==503
            assert (await http.get("/api/mcp/manifest/")).status_code==503
        conn._retry_after=0
        with patch.object(type(conn.client),"bootstrap",return_value=doc()):
            assert (await http.get("/health/ready")).status_code==200
            assert (await http.get("/api/mcp/manifest/")).status_code==401
            assert (await http.get("/mcp")).status_code==401 or (await http.get("/mcp")).status_code==405


def test_product_bootstrap_does_not_follow_redirect(monkeypatch):
    from badana_mcp import ProductLinkClient
    real=httpx.Client
    def handler(req):
        assert req.url.host=="danapol.example"
        assert req.url.path=="/connect/v1/bootstrap/"
        assert req.headers["authorization"].startswith("Basic ")
        return httpx.Response(302,headers={"Location":"https://evil.example"})
    monkeypatch.setattr("badana_mcp.link.httpx.Client",
        lambda **kw:real(transport=httpx.MockTransport(handler),**kw))
    with pytest.raises(Unavailable):
        ProductLinkClient(ORIGIN,CID,SECRET).bootstrap()
