import base64

import httpx
import pytest

from badana_mcp import ProductLinkClient, Forbidden, InvalidInput, Unavailable

ORIGIN = "https://danapol.example"
CLIENT = "danapol-app-" + "a"*32
SECRET = "b"*43
STATE = "s"*43
CHALLENGE = "c"*43
REDIRECT = "https://erp.example/profile"
ISSUER = "https://auth.example/realms/badana"


def install(monkeypatch, handler):
    real = httpx.Client
    def create(**kwargs):
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return real(transport=httpx.MockTransport(handler), **kwargs)
    monkeypatch.setattr("badana_mcp.link.httpx.Client", create)


def test_authenticated_handoff_and_sync(monkeypatch):
    import json
    def handle(req):
        assert req.headers["authorization"] == "Basic " + base64.b64encode((CLIENT+":"+SECRET).encode()).decode()
        assert req.url.host == "danapol.example"
        body = json.loads(req.content)
        assert SECRET not in req.content.decode()
        if req.url.path.endswith("/start/"):
            assert body == {"local_subject":"42", "mobile":"09120000000", "display_name":"User", "redirect_uri":REDIRECT,
                            "state":STATE, "code_challenge":CHALLENGE}
            return httpx.Response(201, json={"handoff_url":ORIGIN+"/connect/handoff/#"+"t"*43})
        if req.url.path.endswith("/complete/"):
            assert body == {"local_subject":"42", "state":STATE, "keycloak_subject":"central"}
            return httpx.Response(200, json={"issuer":ISSUER,"subject":"central","status":"linked"})
        if req.url.path.endswith("/bind-mobile/"):
            assert body == {"local_subject":"42","mobile":"09120000000","keycloak_subject":"central"}
            return httpx.Response(200,json={"status":"bound"})
        assert req.url.path.endswith("/manifest/") and body == {}
        return httpx.Response(200,json={"service":"danaro-erp","active":False,"added":["get"],"changed":[],"removed":[]})
    install(monkeypatch, handle)
    client = ProductLinkClient(ORIGIN, CLIENT, SECRET)
    assert SECRET not in repr(client)
    assert client.sync_manifest()["added"] == ["get"]
    assert client.bind_existing_mobile(local_subject="42",mobile="09120000000",keycloak_subject="central")
    assert client.start(local_subject="42", mobile="09120000000", display_name="User", redirect_uri=REDIRECT,
                        state=STATE, code_challenge=CHALLENGE).endswith("t"*43)
    assert client.complete(local_subject="42", state=STATE, keycloak_subject="central", issuer=ISSUER) == "central"


@pytest.mark.parametrize("url", ["http://danapol.example", ORIGIN+"/", ORIGIN+"@evil.example", ORIGIN+"/api", ORIGIN+"?x=1"])
def test_invalid_origin(url):
    with pytest.raises(InvalidInput):
        ProductLinkClient(url, CLIENT, SECRET)


@pytest.mark.parametrize("url", ["https://evil.example/connect/handoff/#"+"t"*43, ORIGIN+"/other/#"+"t"*43, ORIGIN+"/connect/handoff/#bad"])
def test_untrusted_handoff_url(monkeypatch, url):
    install(monkeypatch, lambda req: httpx.Response(201,json={"handoff_url":url}))
    with pytest.raises(Unavailable):
        ProductLinkClient(ORIGIN, CLIENT, SECRET).start(local_subject="42", mobile="09120000000", redirect_uri=REDIRECT,
                                                        state=STATE, code_challenge=CHALLENGE)


def test_reject_redirect_or_wrong_identity(monkeypatch):
    client = ProductLinkClient(ORIGIN, CLIENT, SECRET)
    install(monkeypatch, lambda req: httpx.Response(302,headers={"Location":"https://evil.example"}))
    with pytest.raises(Unavailable):
        client.sync_manifest()


def test_completion_mismatch(monkeypatch):
    install(monkeypatch, lambda req: httpx.Response(200,json={"issuer":ISSUER,"subject":"other","status":"linked"}))
    with pytest.raises(Unavailable):
        ProductLinkClient(ORIGIN, CLIENT, SECRET).complete(local_subject="42", state=STATE,
                                                            keycloak_subject="central", issuer=ISSUER)


def test_denial(monkeypatch):
    install(monkeypatch, lambda req: httpx.Response(403,json={"error":"not_allowed"}))
    with pytest.raises(Forbidden):
        ProductLinkClient(ORIGIN, CLIENT, SECRET).sync_manifest()


def test_empty_mobile_rejected_before_network(monkeypatch):
    def never(req):
        pytest.fail("Invalid assertion reached the network")
    install(monkeypatch,never)
    with pytest.raises(InvalidInput):
        ProductLinkClient(ORIGIN,CLIENT,SECRET).start(local_subject="42",mobile="",
            redirect_uri=REDIRECT,state=STATE,code_challenge=CHALLENGE)
