import json
from uuid import uuid4

import httpx
import pytest

from badana_mcp import BadanaSDK, Forbidden, Conflict, Unavailable
from badana_mcp.sidecar import BackendClient, HTTPProductAdapter, HTTPControlAdapter
from conftest import ISSUER


async def test_backend_read_write_and_machine_boundaries(demo):
    original,_,_,token = demo
    saved = {}
    seen = []
    calls = 0

    async def secret():
        return "service-credential"
    async def admin_secret():
        return "control-credential"

    def handler(request):
        nonlocal calls
        op = request.url.path.removeprefix("/api/badana/bridge/v1/")
        body = json.loads(request.content)
        seen.append((op,body))
        assert request.url.host == "backend.example"
        assert request.headers["Authorization"] == ("Bearer control-credential" if op.startswith("control/") else "Bearer service-credential")
        if op == "ready":
            return httpx.Response(200,json={"ready":True})
        if op == "resolve":
            return httpx.Response(200,json={"user_id":"45" if body["identity"]["subject"]=="alice" else None})
        if op == "capabilities":
            assert body["identity"]["issuer"] == ISSUER
            return httpx.Response(200,json={"organizations":[{"id":"12","name":"First","permissions":["view","write"]}]})
        if op == "authorize":
            assert body["user_id"]=="45" and body["organization_id"]=="12"
            return httpx.Response(200,json={"allowed":True})
        if op == "execute":
            assert body["principal"]["identity"]["subject"]=="alice"
            mutation = body["mutation"]
            if mutation is None:
                return httpx.Response(200,json={"result":{"projects":["p1"]}})
            key=(mutation["namespace"],mutation["key"])
            if key in saved:
                fp,result=saved[key]
                return httpx.Response(200,json={"result":result}) if fp==mutation["fingerprint"] else httpx.Response(409)
            calls+=1
            result={"name":body["arguments"]["name"]}
            saved[key]=(mutation["fingerprint"],result)
            return httpx.Response(200,json={"result":result})
        if op == "control/catalog":
            return httpx.Response(200,json={"organizations":[{"id":"12","name":"First","roles":[{"id":"viewer","name":"Viewer"}]}]})
        if op == "control/authorize":
            return httpx.Response(200,json={"allowed":body["operation"]=="ensure_user"})
        if op == "control/provision":
            assert body["identity"]["subject"]=="new"
            return httpx.Response(200,json={"user_id":"46"})
        return httpx.Response(404)

    transport = httpx.MockTransport(handler)
    backend = BackendClient("https://backend.example",secret,transport=transport)
    adapter = HTTPProductAdapter(backend,allow_writes=True)
    control = HTTPControlAdapter(BackendClient("https://backend.example",admin_secret,transport=transport))
    sdk = BadanaSDK(original.config,adapter,original.user_verifier,control_adapter=control,
                    control_verifier=original.control_verifier)
    adapter.register_tool(sdk,name="projects",description="List",permissions=["view"],read_only=True,
                          input_schema={"type":"object","additionalProperties":False})
    adapter.register_tool(sdk,name="rename",description="Rename",permissions=["write"],read_only=False,
                          input_schema={"type":"object","properties":{"name":{"type":"string"}},"required":["name"],"additionalProperties":False})
    assert await adapter.ready()
    assert await sdk.call_tool(token(),"projects",{},organization="12")=={"projects":["p1"]}
    with pytest.raises(Forbidden):
        await sdk.call_tool(token(),"projects",{},organization="21")
    with pytest.raises(Forbidden):
        await sdk.call_tool(token(subject="bob"),"projects",{},organization="12")
    key=str(uuid4())
    for _ in range(2):
        assert await sdk.call_tool(token(),"rename",{"name":"new"},organization="12",idempotency_key=key)=={"name":"new"}
    assert calls==1
    with pytest.raises(Conflict):
        await sdk.call_tool(token(),"rename",{"name":"other"},organization="12",idempotency_key=key)
    assert (await sdk.catalog(token(machine=True)))["organizations"][0]["id"]=="12"
    body={"operation":"ensure_user","identity":{"issuer":ISSUER,"subject":"new"},"payload":{},"actor":{"danapol_user_id":"1"}}
    assert await sdk.provision(token(machine=True),body,idempotency_key=str(uuid4()))=={"status":"ok","user_id":"46"}
    assert all("eyJ" not in json.dumps(b) and "service-credential" not in json.dumps(b) for _,b in seen)


async def test_fail_closed_and_no_redirects(demo):
    original,_,_,_=demo
    async def secret(): return "test"
    for status in (302,401,500):
        count=0
        def handler(req):
            nonlocal count
            count+=1
            return httpx.Response(status,headers={"Location":"https://other.example"})
        backend=BackendClient("https://backend.example",secret,transport=httpx.MockTransport(handler))
        with pytest.raises(Unavailable):
            await backend.request("ready",{})
        assert count==1
    def handler(req):
        return httpx.Response(200,headers={"Content-Type":"application/json"},content=b'{"ready":true,"ready":false}')
    backend=BackendClient("https://backend.example",secret,transport=httpx.MockTransport(handler))
    with pytest.raises(Unavailable):
        await backend.request("ready",{})
    adapter=HTTPProductAdapter(backend)
    sdk=BadanaSDK(original.config,adapter,original.user_verifier)
    with pytest.raises(ValueError):
        adapter.register_tool(sdk,name="write",description="Write",permissions=["write"],read_only=False,
                              input_schema={"type":"object"})
    for origin in ("http://backend.example","https://backend.example/path","https://@backend.example"):
        with pytest.raises(ValueError):
            BackendClient(origin,secret)
