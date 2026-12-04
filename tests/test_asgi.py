import httpx
import pytest
from uuid import uuid4
from time import time
import jwt
from cryptography.hazmat.primitives import serialization
from badana_mcp.gateway import GatewayProofVerifier, HEADER, TYPE, digest, headers_digest

from badana_mcp.asgi import ASGIApplication
from conftest import ISSUER


ISS = "https://gateway.example/mcp"
AUD = "https://product.example"


def verifier(key):
    return GatewayProofVerifier(issuer=ISS,audience=AUD,public_keys=key.public_key().public_bytes(
        serialization.Encoding.PEM,serialization.PublicFormat.SubjectPublicKeyInfo))


def hook(key):
    async def sign(req):
        now = int(time())
        req.headers[HEADER] = jwt.encode({"iss":ISS,"aud":AUD,"iat":now,"exp":now+30,
            "method":req.method,"target":req.url.raw_path.decode(),"headers":headers_digest(req.headers.get),
            "body":digest(await req.aread())},key,algorithm="RS256",headers={"typ":TYPE})
    return sign


async def test_endpoints_headers_and_transport(demo, signing_key):
    sdk,_,_,token = demo
    app = ASGIApplication(sdk,allowed_hosts=["product.example"],gateway_proof=verifier(signing_key))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://product.example",event_hooks={"request":[hook(signing_key)]}) as client:
        assert (await client.get("/health/ready")).json() == {"status":"ok"}
        assert (await client.get("/api/mcp/manifest/")).json() == sdk.manifest()
        assert (await client.get("/api/mcp/capabilities/")).status_code == 401
        assert (await client.get("/api/mcp/manifest/",headers={"Origin":"https://evil.example"})).status_code == 403
        assert (await client.get("/api/mcp/manifest/",headers={"Host":"evil.example"})).status_code == 403
        headers = {"Authorization":"Bearer "+token(),"Accept":"application/json, text/event-stream",
                   "X-Organization-ID":"12","X-Request-ID":str(uuid4())}
        caps = await client.get("/api/mcp/capabilities/",headers=headers)
        assert caps.status_code == 200 and caps.headers["cache-control"] == "no-store"
        async def rpc(method,params=None):
            return await client.post("/mcp",headers=headers,json={"jsonrpc":"2.0","id":1,
                                              "method":method,"params":params or {}})
        assert (await rpc("initialize",{"protocolVersion":"2025-11-25"})).json()["result"]["protocolVersion"] == "2025-11-25"
        assert (await client.get("/mcp",headers=headers)).status_code == 405
        notif = await client.post("/mcp",headers=headers,json={"jsonrpc":"2.0","method":"notifications/initialized"})
        assert notif.status_code == 202
        assert len((await rpc("tools/list")).json()["result"]["tools"]) == 3
        assert (await rpc("tools/call",{"name":"projects","arguments":{}})).json()["result"]["structuredContent"] == {"projects":["p1"]}
        assert (await rpc("tools/call",{"name":"get_project","arguments":{"project_id":"p2"}})).json()["result"]["isError"]
        assert (await client.post("/mcp",headers={**headers,"Content-Type":"application/json"},
                                 content='{"jsonrpc":"2.0","id":1,"id":2,"method":"ping"}')).status_code == 400
        assert (await client.get("/api/badana/v1/catalog/",headers=headers)).status_code == 401
        machine = {"Authorization":"Bearer "+token(machine=True),"Idempotency-Key":str(uuid4())}
        assert (await client.get("/api/badana/v1/catalog/",headers=machine)).status_code == 200
        data = {"operation":"ensure_user","identity":{"issuer":ISSUER,"subject":"new"},
                "payload":{},"actor":{"danapol_user_id":"1"}}
        assert (await client.post("/api/badana/v1/provisioning/",headers=machine,json=data)).json() == {"status":"ok","user_id":"45"}
        assert (await client.post("/api/badana/v1/provisioning/",headers=headers,json=data)).status_code == 401


async def test_real_mcp_client_compatibility(demo, signing_key):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    sdk,_,_,token = demo
    app = ASGIApplication(sdk,allowed_hosts=["product.example"],gateway_proof=verifier(signing_key))
    headers = {"Authorization":"Bearer "+token(),"X-Organization-ID":"12","X-Request-ID":str(uuid4())}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://product.example",
                                 headers=headers,event_hooks={"request":[hook(signing_key)]}) as client:
        async with streamable_http_client("https://product.example/mcp",http_client=client) as (reader,writer,_):
            async with ClientSession(reader,writer) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert {t.name for t in tools.tools} == {"projects","get_project","rename"}
                result = await session.call_tool("projects",arguments={"limit":1})
                assert not result.isError
                assert result.structuredContent == {"projects":["p1"]}


async def test_gateway_proof_denies_direct_access_and_tampering(demo, signing_key):
    sdk,_,_,token = demo
    app = ASGIApplication(sdk,allowed_hosts=["product.example"],gateway_proof=verifier(signing_key))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url=AUD) as client:
        for path in ("/api/mcp/manifest/","/api/mcp/capabilities/","/api/badana/v1/catalog/"):
            assert (await client.get(path,headers={"Authorization":"Bearer "+token()})).status_code == 401
        auth={"Authorization":"Bearer "+token(),"X-Organization-ID":"12","Accept":"application/json"}
        payload={"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"projects","arguments":{}}}
        assert (await client.post("/mcp",headers=auth,json=payload)).status_code == 401
        req=client.build_request("GET","/api/mcp/manifest/")
        await hook(signing_key)(req)
        assert (await client.send(req)).status_code == 200
        proof=req.headers[HEADER]
        assert (await client.get("/api/mcp/capabilities/",headers={HEADER:proof,**auth})).status_code == 401
        req=client.build_request("POST","/mcp",headers=auth,json=payload)
        await hook(signing_key)(req)
        signed=dict(req.headers)
        assert (await client.send(req)).status_code == 200
        assert (await client.post("/mcp",headers=signed|{"x-organization-id":"21"},json=payload)).status_code == 401
        assert (await client.post("/mcp",headers=signed|{"authorization":"Bearer "+token(subject="bob")},json=payload)).status_code == 401
        assert (await client.post("/mcp",headers=signed,json=payload|{"id":2})).status_code == 401
        now=int(time())
        for audience,iat,exp in [(AUD,now-40,now-10),("https://other.example",now,now+30),(AUD,now,now+120)]:
            proof=jwt.encode({"iss":ISS,"aud":audience,"iat":iat,"exp":exp,"method":"GET",
                "target":"/api/mcp/manifest/","headers":headers_digest(lambda _:None),"body":digest(b"")},
                signing_key,algorithm="RS256",headers={"typ":TYPE})
            assert (await client.get("/api/mcp/manifest/",headers={HEADER:proof})).status_code==401
        assert (await client.get("/health/live")).status_code==200
