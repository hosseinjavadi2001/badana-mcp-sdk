import httpx
import pytest
from uuid import uuid4

from badana_mcp.asgi import ASGIApplication
from conftest import ISSUER


async def test_endpoints_headers_and_transport(demo):
    sdk,_,_,token = demo
    app = ASGIApplication(sdk,allowed_hosts=["product.example"])
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://product.example") as client:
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


async def test_real_mcp_client_compatibility(demo):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    sdk,_,_,token = demo
    app = ASGIApplication(sdk,allowed_hosts=["product.example"])
    headers = {"Authorization":"Bearer "+token(),"X-Organization-ID":"12","X-Request-ID":str(uuid4())}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app),base_url="https://product.example",
                                 headers=headers) as client:
        async with streamable_http_client("https://product.example/mcp",http_client=client) as (reader,writer,_):
            async with ClientSession(reader,writer) as session:
                await session.initialize()
                tools = await session.list_tools()
                assert {t.name for t in tools.tools} == {"projects","get_project","rename"}
                result = await session.call_tool("projects",arguments={"limit":1})
                assert not result.isError
                assert result.structuredContent == {"projects":["p1"]}
