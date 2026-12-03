import pytest
from badana_mcp.tools import ToolRegistry


def test_schema_inference_and_explicit_registration():
    registry = ToolRegistry("demo")

    @registry.tool(permissions=["view"],read_only=True)
    async def tool(context, count:int=10, query:str|None=None, ids:list[int]=[]):
        """Read."""
        return {}

    schema=registry.get("tool").manifest()["input_schema"]
    assert schema["properties"]["count"]["type"]=="integer"
    assert schema["properties"]["query"]["anyOf"]==[{"type":"string"},{"type":"null"}]
    assert schema["additionalProperties"] is False
    with pytest.raises(ValueError):
        @registry.tool(permissions=[],read_only=True)
        async def invalid(context):
            """Read."""
            return {}
    with pytest.raises(ValueError):
        @registry.tool(permissions=["view"],read_only=True)
        async def bad(context,organization_id:str):
            """Read."""
            return {}
    registry.freeze()
    with pytest.raises(RuntimeError):
        @registry.tool(permissions=["view"],read_only=True)
        async def later(context):
            """Read."""
            return {}
