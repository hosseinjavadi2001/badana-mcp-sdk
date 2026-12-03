from uuid import uuid4

import pytest
from badana_mcp import AuthenticationError, Conflict, Forbidden, InvalidInput
from conftest import ISSUER


async def test_manifest_and_permissions(demo):
    sdk,adapter,_,token = demo
    manifest = sdk.manifest()
    assert manifest["protocol_version"] == "1.0"
    assert manifest["service"]["audience"] == "demo-erp-api"
    assert manifest["service"]["exchange_scope"] == "demo-erp:access"
    assert set(manifest["tools"][0]) == {"name","description","read_only","permissions","input_schema"}
    assert "issuer" not in str(manifest)
    a = await sdk.capabilities(token())
    b = await sdk.capabilities(token(subject="bob"))
    assert {x["id"] for x in a["organizations"]} == {"12","21"}
    assert [x["id"] for x in b["organizations"]] == ["21"]
    assert {x["name"] for x in await sdk.list_tools(token())} == {"projects","get_project","rename"}
    assert {x["name"] for x in await sdk.list_tools(token(subject="bob"))} == {"projects","get_project"}
    assert {x["name"] for x in await sdk.list_tools(token(),organization="21")} == {"projects","get_project"}
    with pytest.raises(Forbidden):
        await sdk.call_tool(token(subject="bob"),"projects",{},organization="12")
    with pytest.raises(Forbidden):
        await sdk.call_tool(token(),"get_project",{"project_id":"p2"},organization="12")
    with pytest.raises(InvalidInput):
        await sdk.call_tool(token(),"projects",{})
    with pytest.raises(InvalidInput):
        await sdk.call_tool(token(),"projects",{"org_id":"21"},organization="12")
    with pytest.raises(InvalidInput):
        await sdk.call_tool(token(),"projects",{"limit":"wrong"},organization="12")
    assert await sdk.call_tool(token(),"get_project",{"project_id":"p1"},organization="12") == {"name":"First"}
    adapter.revoked = True
    with pytest.raises(Forbidden):
        await sdk.call_tool(token(),"projects",{},organization="12")


async def test_write_replay_and_org_bounds(demo):
    sdk,adapter,_,token = demo
    args={"project_id":"p1","name":"New"}
    key=str(uuid4())
    with pytest.raises(InvalidInput):
        await sdk.call_tool(token(),"rename",args,organization="12")
    with pytest.raises(Forbidden):
        await sdk.call_tool(token(subject="bob"),"rename",args,organization="21",idempotency_key=key)
    for _ in range(2):
        assert await sdk.call_tool(token(),"rename",args,organization="12",idempotency_key=key) == {"name":"New"}
    assert adapter.writes == 1
    with pytest.raises(Conflict):
        await sdk.call_tool(token(),"rename",{**args,"name":"Other"},organization="12",idempotency_key=key)
    adapter.revoked = True
    with pytest.raises(Forbidden):
        await sdk.call_tool(token(),"rename",args,organization="12",idempotency_key=key)


async def test_control_provisioning_policy(demo):
    sdk,_,admin,token = demo
    assert await sdk.catalog(token(machine=True)) == {
        "organizations":[{"id":"12","name":"First","roles":[{"id":"viewer","name":"Viewer"}]}]}
    data = {"operation":"ensure_user","identity":{"issuer":ISSUER,"subject":"new-user"},
            "payload":{},"actor":{"danapol_user_id":"1"}}
    key=str(uuid4())
    with pytest.raises(AuthenticationError):
        await sdk.provision(token(),data,idempotency_key=key)
    with pytest.raises(InvalidInput):
        await sdk.provision(token(machine=True),data)
    for _ in range(2):
        assert await sdk.provision(token(machine=True),data,idempotency_key=key) == {"status":"ok","user_id":"45"}
    assert admin.created == 1
    with pytest.raises(Conflict):
        await sdk.provision(token(machine=True),{**data,"identity":{"issuer":ISSUER,"subject":"different"}},idempotency_key=key)
    with pytest.raises(Forbidden):
        await sdk.provision(token(machine=True),{**data,"operation":"set_membership","payload":{"organization_id":"12","role":"admin"}},idempotency_key=str(uuid4()))
    with pytest.raises(InvalidInput):
        await sdk.provision(token(machine=True),{**data,"identity":{"issuer":"https://wrong","subject":"x"}},idempotency_key=str(uuid4()))
