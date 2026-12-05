"""Three-setting, authenticated DanaPol discovery for framework integrations.

No JWT-provided URL or key is trusted. The configured HTTPS DanaPol origin and
product trust credential are the sole bootstrap channel. A bounded cache is
refreshed before each expiry; failed refresh never falls back to unsigned MCP.
"""
import asyncio
from dataclasses import dataclass
import os
from threading import RLock
from time import monotonic
from urllib.parse import urlsplit

from .asgi import ASGIApplication,response
from .auth import JWTVerifier
from .config import JWTConfig,ProductConfig
from .core import BadanaSDK
from .errors import SDKError,Unavailable
from .gateway import GatewayProofVerifier
from .link import ProductLinkClient,_https

ENV=("DANAPOL_URL","DANAPOL_CLIENT_ID","DANAPOL_CLIENT_SECRET")
MAX_TTL=60


class ConfigurationError(ValueError):
    """Only field names or fixed diagnostic codes, never credentials."""
    def __init__(self,problems):
        self.problems=tuple(problems)
        super().__init__("DanaPol configuration: "+", ".join(self.problems))


@dataclass(frozen=True)
class ManagedConfiguration:
    product: ProductConfig
    user_jwt: JWTConfig
    origin: str
    allowed_hosts: tuple
    resource: str
    redirect_uri: str
    proof_issuer: str
    public_keys: tuple
    login_ready: bool

    def verifier(self):
        return JWTVerifier(self.user_jwt)

    def gateway_verifier(self):
        return GatewayProofVerifier(issuer=self.proof_issuer,audience=self.origin,public_keys=self.public_keys)


def parse_configuration(doc,client_id,expected=None):
    """Validate all independent configuration groups in one diagnostic."""
    problems=[]
    if not isinstance(doc,dict):
        raise ConfigurationError(("bootstrap response",))
    if doc.get("version")!="1" or doc.get("client_id")!=client_id:
        problems.append("version/client_id")
    ttl=doc.get("expires_in")
    if type(ttl) is not int or not 1<=ttl<=MAX_TTL:
        problems.append("expires_in")
    product=None
    try:
        p,s=doc["product"],doc["service"]
        product=ProductConfig(p["slug"],p["name"],s["slug"],s["requires_organization"],
                              s["mcp_path"],s["capabilities_path"])
        if s["audience"]!=product.audience or s["scope"]!=product.access_scope:
            raise ValueError
        if expected and (product.product_slug,product.service_slug,product.requires_organization,
                         product.mcp_path,product.capabilities_path)!=(expected.product_slug,expected.service_slug,
                         expected.requires_organization,expected.mcp_path,expected.capabilities_path):
            raise ValueError
    except (KeyError,TypeError,ValueError,AttributeError):
        problems.append("product/service")
    origin=None
    try:
        origin=_https(doc["origin"],origin=True)
        hosts=doc["allowed_hosts"]
        if hosts!=[urlsplit(origin).netloc]:
            raise ValueError
    except (KeyError,TypeError,ValueError,SDKError):
        problems.append("origin/allowed_hosts")
    try:
        resource=_https(doc["resource"])
        redirect=_https(doc["redirect_uri"])
        issuer=_https(doc["issuer"])
        if urlsplit(resource).path!="/mcp" or issuer.endswith("/") or doc["allowed_clients"]!=[resource]:
            raise ValueError
    except (KeyError,TypeError,ValueError,SDKError):
        problems.append("issuer/resource/redirect_uri/allowed_clients")
    try:
        proof_issuer=_https(doc["proof_issuer"])
        if proof_issuer!=doc["resource"] or not isinstance(doc["public_keys"],list):
            raise ValueError
        keys=tuple(doc["public_keys"])
        if origin is None or not all(isinstance(k,str) and len(k)<=8192 for k in keys):
            raise ValueError
        GatewayProofVerifier(issuer=proof_issuer,audience=origin,public_keys=keys)
    except (KeyError,TypeError,ValueError,SDKError):
        problems.append("proof_issuer/public_keys")
    if type(doc.get("login_ready")) is not bool:
        problems.append("login_ready")
    if problems:
        raise ConfigurationError(problems)
    jwt=JWTConfig.keycloak(issuer=issuer,audience=product.audience,required_scope=product.access_scope,
                           allowed_clients=frozenset({resource}))
    return ManagedConfiguration(product,jwt,origin,tuple(hosts),resource,redirect,proof_issuer,
                                keys,doc["login_ready"]),ttl


class ManagedConnection:
    def __init__(self,origin,client_id,client_secret,*,expected_product=None,timeout=10):
        self.client=ProductLinkClient(origin,client_id,client_secret,timeout)
        self.expected_product=expected_product
        self._lock=RLock()
        self._value=None
        self._expires=0.0
        self._retry_after=0.0

    @classmethod
    def from_env(cls,env=None,*,expected_product=None):
        env=os.environ if env is None else env
        problems=[]
        for name in ENV:
            value=env.get(name)
            if not isinstance(value,str) or not value or value.strip()!=value:
                problems.append(name)
        if problems:
            raise ConfigurationError(problems)
        # Report malformed fields together, not raw values.
        try:
            _https(env[ENV[0]],origin=True)
        except SDKError:
            problems.append(ENV[0])
        from .link import _CLIENT,_OPAQUE
        if not _CLIENT.fullmatch(env[ENV[1]]):
            problems.append(ENV[1])
        if not _OPAQUE.fullmatch(env[ENV[2]]):
            problems.append(ENV[2])
        if problems:
            raise ConfigurationError(problems)
        return cls(*(env[k] for k in ENV),expected_product=expected_product)

    def configuration(self,*,force=False):
        with self._lock:
            now=monotonic()
            if not force and self._value is not None and now<self._expires:
                return self._value
            if now<self._retry_after:
                raise Unavailable()
            try:
                value,ttl=parse_configuration(self.client.bootstrap(),self.client.client_id,self.expected_product)
            except (SDKError,ConfigurationError):
                self._retry_after=monotonic()+5
                self._expires=0
                raise
            self._value=value
            self._expires=monotonic()+ttl
            self._retry_after=0
            return value

    def sync_manifest(self):
        self.configuration()
        return self.client.sync_manifest()

    def application(self,factory):
        """factory(configuration) -> BadanaSDK; no network during app construction."""
        return ManagedASGIApplication(self,factory)


class ManagedASGIApplication:
    def __init__(self,connection,factory):
        self.connection=connection
        self.factory=factory
        self._snapshot=None
        self._application=None
        self._lock=asyncio.Lock()

    async def __call__(self,scope,receive,send):
        if scope["type"]=="lifespan":
            # Never make the host process depend on remote availability at boot.
            while True:
                event=await receive()
                if event["type"]=="lifespan.startup":
                    await send({"type":"lifespan.startup.complete"})
                elif event["type"]=="lifespan.shutdown":
                    await send({"type":"lifespan.shutdown.complete"})
                    return
        if scope["type"]!="http":
            return
        if scope["path"]=="/health/live":
            await response(send,200,{"status":"ok"})
            return
        try:
            snapshot=await asyncio.to_thread(self.connection.configuration)
            async with self._lock:
                if snapshot!=self._snapshot:
                    sdk=self.factory(snapshot)
                    if (not isinstance(sdk,BadanaSDK) or sdk.config!=snapshot.product
                            or sdk.user_verifier.config!=snapshot.user_jwt):
                        raise ConfigurationError(("SDK factory mismatch",))
                    self._application=ASGIApplication(sdk,allowed_hosts=snapshot.allowed_hosts,
                                                      gateway_proof=snapshot.gateway_verifier())
                    self._snapshot=snapshot
                app=self._application
            await app(scope,receive,send)
        except (SDKError,ConfigurationError):
            await response(send,503,{"error":"danapol_configuration_unavailable"})
