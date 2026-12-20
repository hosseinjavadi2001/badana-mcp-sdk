"""Offline standard gateway OBO profile; no live peer or token exchange."""
import httpx
import pytest
from badana_mcp import BadanaSDK, ProductConfig
from badana_mcp.obo import OBOReadOnlyApplication

PEER = "10.51.0.7"
ORIGIN = "https://product.example"


def candidate(demo):
    source,adapter,_,token = demo
    sdk = BadanaSDK(source.config, adapter, source.user_verifier)
    @sdk.tool(permissions=["view"],read_only=True)
    async def projects(context, limit:int=20):
        """List accessible project IDs."""
        return {"projects":list(adapter.records[context.organization.id])[:limit]}
    return sdk,adapter,token


async def test_delegated_user_and_peer_boundaries(demo):
    sdk,adapter,token=candidate(demo)
    app=OBOReadOnlyApplication(sdk,allowed_hosts=["product.example"],trusted_gateway_peers=[PEER])
    headers={"Authorization":"Bearer "+token(),"Accept":"application/json","X-Organization-ID":"12"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=(PEER,3000)),base_url=ORIGIN) as client:
        async def rpc(method,params=None,h=None):
            return await client.post("/mcp",headers=headers if h is None else h,json={
                "jsonrpc":"2.0","id":1,"method":method,"params":params or {}})
        assert (await rpc("initialize",{"protocolVersion":"2025-11-25"})).status_code==200
        assert [x["name"] for x in (await rpc("tools/list")).json()["result"]["tools"]]==["projects"]
        data={"name":"projects","arguments":{}}
        assert (await rpc("tools/call",data)).json()["result"]["structuredContent"]=={"projects":["p1"]}
        foreign={**headers,"Authorization":"Bearer "+token(subject="bob")}
        assert (await rpc("tools/call",data,h=foreign)).json()["result"]["isError"]
        assert (await rpc("tools/call",data,h={k:v for k,v in headers.items() if k!="X-Organization-ID"})).json()["result"]["isError"]
        for bad in (token(aud="gateway"),token(azp="foreign"),token(scope="wrong"),token(machine=True)):
            assert (await rpc("tools/call",data,h={**headers,"Authorization":"Bearer "+bad})).status_code==401
        assert (await rpc("tools/call",data,h={"Accept":"application/json","X-User":"alice","X-Organization-ID":"12"})).status_code==401
        assert (await client.get("/api/mcp/manifest/",headers=headers)).status_code==404
        assert (await client.get("/api/badana/v1/catalog/",headers=headers)).status_code==404
        assert (await client.post("/api/badana/v1/provisioning/",headers=headers,json={})).status_code==404
        adapter.revoked=True
        assert (await rpc("tools/call",data)).json()["result"]["isError"]
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=("10.51.0.8",3000)),base_url=ORIGIN) as client:
        assert (await client.get("/api/mcp/capabilities/",headers={**headers,"X-Forwarded-For":PEER})).status_code==401
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=(PEER,3000)),base_url="http://product.example") as client:
        assert (await client.get("/api/mcp/capabilities/",headers={**headers,"X-Forwarded-Proto":"https"})).status_code==401


def test_profile_cannot_enable_writes_control_or_public_peers(demo):
    source,_,_,_=demo
    with pytest.raises(ValueError):
        OBOReadOnlyApplication(source,allowed_hosts=["product.example"],trusted_gateway_peers=[PEER])
    sdk,_,_=candidate(demo)
    for peers in ([],["1.1.1.1"],["10.51.0.0/24"],["127.0.0.1"],PEER):
        with pytest.raises(ValueError):
            OBOReadOnlyApplication(sdk,allowed_hosts=["product.example"],trusted_gateway_peers=peers)
    @sdk.tool(permissions=["view"],read_only=False)
    async def mutate(context):
        """A write must not be registered in this profile."""
        return {}
    with pytest.raises(ValueError):
        OBOReadOnlyApplication(sdk,allowed_hosts=["product.example"],trusted_gateway_peers=[PEER])
