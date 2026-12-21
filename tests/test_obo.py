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


def standard_env():
    return {"BADANA_PRODUCT_SLUG":"demo", "BADANA_PRODUCT_NAME":"Demo",
            "BADANA_SERVICE_SLUG":"demo-erp", "BADANA_OIDC_ISSUER":"https://id.example/realms/test",
            "BADANA_OBO_EXCHANGE_CLIENT":"mcp-gateway-web",
            "BADANA_ALLOWED_HOSTS":"product.example", "BADANA_OBO_GATEWAY_PEERS":PEER}


async def test_standard_profile_explicit_tenant_and_exact_gateway_contract(demo):
    from badana_mcp import OBOSettings, JWTVerifier
    from badana_mcp.asgi import ASGIApplication
    from badana_mcp.obo import ORGANIZATIONS_TOOL
    source, adapter, _, token = demo
    settings = OBOSettings.from_env(standard_env())
    assert settings.product.access_scope == settings.product.audience == "demo-erp-api"
    sdk = BadanaSDK(settings.product, adapter,
                    JWTVerifier(settings.user_jwt,loader=source.user_verifier._loader))

    @sdk.tool(permissions=["view"],read_only=True)
    async def get_project(context,project_id:str):
        """Read a project."""
        return {"name":adapter.records[context.organization.id][project_id]}

    app = settings.application(sdk)
    plan = app.registration_plan(ORIGIN+"/mcp")
    assert plan["scopes"] == ["demo-erp-api"] and plan["target_audience"] == "demo-erp-api"
    assert plan["egress_auth_mode"] == "obo_exchange"
    for url in ("http://product.example/mcp","https://other.example/mcp",ORIGIN+"/else"):
        with pytest.raises(ValueError):
            app.registration_plan(url)
    assert plan["tools"][1]["inputSchema"]["required"] == ["organization_id","arguments"]
    with pytest.raises(RuntimeError):
        sdk.register_tool(name="late",description="late",permissions=["view"],read_only=False,
                          input_schema={"type":"object"},handler=get_project)

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=(PEER,3000)),base_url=ORIGIN) as client:
        async def rpc(method,params=None,subject="alice",overrides=None,headers=None):
            claims={"azp":"mcp-gateway-web","scope":"demo-erp-api",**(overrides or {})}
            h={"Authorization":"Bearer "+token(subject=subject,**claims),"Accept":"application/json",**(headers or {})}
            return await client.post("/mcp",headers=h,json={
                "jsonrpc":"2.0","id":1,"method":method,"params":params or {}})
        listed = (await rpc("tools/list")).json()["result"]["tools"]
        assert listed == plan["tools"]
        orgs = await rpc("tools/call",{"name":ORGANIZATIONS_TOOL},subject="bob")
        assert orgs.json()["result"]["structuredContent"] == {"organizations":[{"id":"21","name":"Second"}]}
        args={"name":"get_project","arguments":{"organization_id":"12","arguments":{"project_id":"p1"}}}
        assert (await rpc("tools/call",args)).json()["result"]["structuredContent"] == {"name":"First"}
        for r in (await rpc("tools/call",args,subject="bob"),
                  await rpc("tools/call",args,headers={"X-Organization-ID":"21"}),
                  await rpc("tools/call",args,headers={"Idempotency-Key":"abc"}),
                  await rpc("tools/call",{"name":"get_project","arguments":{"project_id":"p1"}}),
                  await rpc("tools/call",{"name":"get_project","arguments":{"organization_id":"12","arguments":{"project_id":"p2"}}})):
            assert r.json()["result"]["isError"]
        for claims in ({"scope":"demo-erp:access"},{"azp":"other"},{"aud":["demo-erp-api","other"]}):
            assert (await rpc("tools/call",args,overrides=claims)).status_code==401
        adapter.revoked=True
        assert (await rpc("tools/call",args)).json()["result"]["isError"]
        assert (await rpc("tools/call",{"name":ORGANIZATIONS_TOOL})).json()["result"]["isError"]


def test_standard_config_rejects_unsafe_options():
    from badana_mcp import OBOSettings
    for changes in ({"BADANA_CONTROL_ENABLED":"true"},{"BADANA_BACKEND_ALLOW_WRITES":"true"},
                    {"BADANA_REQUIRES_ORGANIZATION":"false"},{"BADANA_OBO_EXCHANGE_CLIENT":"a,b"},
                    {"BADANA_OBO_EXCHANGE_CLIENT":"*"},{"BADANA_JWKS_URL":"https://other.example/keys"}):
        with pytest.raises(ValueError):
            OBOSettings.from_env({**standard_env(),**changes})


async def test_gateway_discovery_token_only_lists_metadata(demo):
    import hashlib
    import secrets
    from badana_mcp import OBOSettings, JWTVerifier
    from badana_mcp.obo import ORGANIZATIONS_TOOL
    source, adapter, _, token = demo
    secret = "bd-discovery-v1." + secrets.token_urlsafe(32)
    digest = hashlib.sha256(secret.encode()).hexdigest()
    settings = OBOSettings.from_env({**standard_env(), "BADANA_OBO_DISCOVERY_TOKEN_SHA256": digest})
    sdk = BadanaSDK(settings.product, adapter,
                    JWTVerifier(settings.user_jwt, loader=source.user_verifier._loader))
    @sdk.tool(permissions=["view"], read_only=True)
    async def project(context):
        """Read a project."""
        return {"project": "sensitive"}
    app = settings.application(sdk)
    plan = app.registration_plan(ORIGIN + "/mcp")
    assert plan["discovery_auth"] == "metadata_only_bearer"
    assert secret not in str(plan) and digest not in str(plan)
    async def check(peer, origin):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app,client=(peer,3000)),base_url=origin) as client:
            async def rpc(method, params=None, credential=secret, extra=None):
                return await client.post("/mcp", headers={"Authorization":"Bearer "+credential,
                    "Accept":"application/json", **(extra or {})}, json={"jsonrpc":"2.0","id":1,
                    "method":method,"params":params or {}})
            if peer != PEER or not origin.startswith("https:"):
                assert (await rpc("tools/list")).status_code == 401
                return
            assert (await rpc("initialize", {"protocolVersion":"2025-11-25"})).status_code == 200
            assert (await rpc("tools/list")).json()["result"]["tools"] == plan["tools"]
            for name,args in [(ORGANIZATIONS_TOOL,{}),("project",{"organization_id":"12","arguments":{}})]:
                assert (await rpc("tools/call",{"name":name,"arguments":args})).json()["result"]["isError"]
            assert (await rpc("tools/list",extra={"X-Organization-ID":"12"})).json().get("error") is not None
            assert (await rpc("tools/list",credential="bd-discovery-v1."+secrets.token_urlsafe(32))).status_code == 401
            ingress=token(aud="mcp-gateway",azp="mcp-gateway-consumer",scope="openid")
            assert (await rpc("tools/list",credential=ingress)).status_code == 401
            assert (await client.get("/api/mcp/capabilities/",headers={"Authorization":"Bearer "+secret})).status_code == 401
            assert (await client.get("/api/mcp/manifest/",headers={"Authorization":"Bearer "+secret})).status_code == 404
    await check(PEER,ORIGIN)
    await check("10.51.0.8",ORIGIN)
    await check(PEER,"http://product.example")
