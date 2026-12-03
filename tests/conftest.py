import time
from dataclasses import replace
from uuid import uuid4

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from badana_mcp import (BadanaSDK, Capabilities, Conflict, ControlAdapter,
                        JWTConfig, JWTVerifier, Organization, ProductAdapter, ProductConfig)

ISSUER = "https://id.example/realms/test"
GATEWAY = "https://gateway.example/mcp"
CONTROL = "product-admin"
MACHINE = "machine-subject"


@pytest.fixture(scope="session")
def signing_key():
    return rsa.generate_private_key(public_exponent=65537,key_size=2048)


def jwk(key, kid="key1"):
    return {**RSAAlgorithm.to_jwk(key.public_key(),as_dict=True),"kid":kid,"use":"sig","alg":"RS256"}


class DemoAdapter(ProductAdapter):
    def __init__(self):
        self.revoked = False
        self.records = {"12":{"p1":"First"},"21":{"p2":"Second"}}
        self.committed = {}
        self.writes = 0

    async def resolve_user(self, identity):
        return identity.subject if identity.issuer == ISSUER and identity.subject in ("alice","bob") and not self.revoked else None

    async def capabilities(self, user):
        orgs = {"alice":(Organization("12","First",frozenset({"view","write"})),
                         Organization("21","Second",frozenset({"view"}))),
                "bob":(Organization("21","Second",frozenset({"view"})),)}
        return Capabilities(organizations=orgs.get(user,()))

    async def authorize(self, context, tool, arguments):
        if self.revoked or context.organization is None:
            return False
        if tool == "rename" and (context.user != "alice" or context.organization.id != "12"):
            return False
        pid = arguments.get("project_id")
        return pid is None or pid in self.records[context.organization.id]

    async def write_once(self, context, mutation, execute):
        # Test double only; production adapters must persist atomically.
        k = (mutation.namespace,mutation.key)
        if k in self.committed:
            old_fp,result = self.committed[k]
            if old_fp != mutation.fingerprint:
                raise Conflict()
            return result
        result = await execute(replace(context,transaction="test-transaction"))
        self.committed[k] = (mutation.fingerprint,result)
        return result


class DemoControl(ControlAdapter):
    def __init__(self):
        self.committed = {}
        self.created = 0

    async def catalog(self, principal):
        return {"organizations":[{"id":"12","name":"First","roles":[{"id":"viewer","name":"Viewer"}]}],
                "private":"do not return"}

    async def authorize(self, request):
        if request.operation == "set_membership":
            return request.payload == {"organization_id":"12","role":"viewer"}
        return request.operation == "ensure_user"

    async def provision_once(self, request):
        k = (request.mutation.namespace,request.mutation.key)
        if k in self.committed:
            fp,result = self.committed[k]
            if fp != request.mutation.fingerprint:
                raise Conflict()
            return result
        self.created += 1
        self.committed[k] = (request.mutation.fingerprint,"45")
        return "45"


@pytest.fixture
def demo(signing_key):
    config = ProductConfig("demo","Demo","demo-erp")
    async def loader():
        return {"keys":[jwk(signing_key)]}
    user = JWTVerifier(JWTConfig.keycloak(issuer=ISSUER,audience=config.audience,
                      required_scope=config.access_scope,allowed_clients={GATEWAY}),loader=loader)
    control = JWTVerifier(JWTConfig.keycloak(issuer=ISSUER,audience=config.control_audience,
                         required_scope=config.control_scope,allowed_clients={CONTROL},
                         allowed_subjects={MACHINE}),loader=loader)
    adapter, admin = DemoAdapter(),DemoControl()
    sdk = BadanaSDK(config,adapter,user,control_adapter=admin,control_verifier=control)

    @sdk.tool(permissions=["view"],read_only=True)
    async def projects(context, limit:int=20):
        """List accessible projects."""
        return {"projects":list(adapter.records[context.organization.id])[:limit]}

    @sdk.tool(permissions=["view"],read_only=True)
    async def get_project(context,project_id:str):
        """Read a project."""
        return {"name":adapter.records[context.organization.id][project_id]}

    @sdk.tool(permissions=["write"],read_only=False)
    async def rename(context,project_id:str,name:str):
        """Rename a project."""
        assert context.transaction == "test-transaction"
        adapter.records[context.organization.id][project_id] = name
        adapter.writes += 1
        return {"name":name}

    def token(*, subject="alice",machine=False, **overrides):
        now = int(time.time())
        claims = {"iss":ISSUER,"aud":config.control_audience if machine else config.audience,
                  "sub":MACHINE if machine else subject,"azp":CONTROL if machine else GATEWAY,
                  "typ":"Bearer","scope":config.control_scope if machine else config.access_scope,
                  "iat":now,"exp":now+120}
        claims.update(overrides)
        return jwt.encode(claims,signing_key,algorithm="RS256",headers={"kid":"key1"})
    return sdk,adapter,admin,token
