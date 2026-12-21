import json
from pathlib import Path

import pytest

from badana_mcp.cli import main, sidecar_from_file
from badana_mcp.settings import SDKSettings


ENV={"BADANA_PRODUCT_SLUG":"example","BADANA_PRODUCT_NAME":"Example","BADANA_SERVICE_SLUG":"example-erp",
     "BADANA_OIDC_ISSUER":"https://identity.example/realms/example","BADANA_MCP_ALLOWED_CLIENTS":"https://gateway.example/mcp",
     "BADANA_ALLOWED_HOSTS":"localhost:8000","BADANA_BACKEND_ORIGIN":"https://backend.example",
     "BADANA_BACKEND_TOKEN":"not-a-real-secret"}


def test_environment_and_cli(monkeypatch,capsys):
    for k,v in ENV.items():
        monkeypatch.setenv(k,v)
    config=Path(__file__).resolve().parents[1]/"examples"/"sidecar.toml"
    sdk,settings=sidecar_from_file(config,ENV)
    assert settings.product.audience=="example-erp-api"
    assert sdk.control_adapter is None
    assert main(["check","--sidecar",str(config)])==0
    assert "Local configuration" in capsys.readouterr().out
    assert main(["manifest","--sidecar",str(config)])==0
    out=capsys.readouterr().out
    assert json.loads(out)["tools"][0]["name"]=="list_projects"
    assert "not-a-real-secret" not in out
    with pytest.raises(ValueError):
        SDKSettings.from_env({**ENV,"BADANA_REQUIRES_ORGANIZATION":"maybe"})
    with pytest.raises(ValueError):
        SDKSettings.from_env({**ENV,"BADANA_CONTROL_ENABLED":"true"})


def test_obo_cli_plan_does_not_require_signed_gateway_settings(monkeypatch,capsys):
    env={**ENV,"BADANA_OBO_EXCHANGE_CLIENT":"mcp-gateway-web",
         "BADANA_OBO_GATEWAY_PEERS":"10.51.0.7","BADANA_ALLOWED_HOSTS":"product.example"}
    for k,v in env.items():
        monkeypatch.setenv(k,v)
    config=Path(__file__).resolve().parents[1]/"examples"/"sidecar.toml"
    assert main(["obo-plan","--sidecar",str(config),"--upstream","https://product.example/mcp"])==0
    out=capsys.readouterr().out
    plan=json.loads(out)
    assert plan["target_audience"]==plan["scopes"][0]=="example-erp-api"
    assert plan["tools"][0]["name"]=="badana_list_organizations"
    assert "not-a-real-secret" not in out
    # No listener must start without explicit TLS certificate and key.
    assert main(["serve","--profile","obo","--sidecar",str(config)]) in (1,2)
