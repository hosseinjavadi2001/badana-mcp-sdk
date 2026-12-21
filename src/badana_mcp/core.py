"""The integration core can be called from any framework or transport."""
from dataclasses import replace
from copy import deepcopy
from time import time
import logging
from uuid import UUID, uuid4

from .adapters import Capabilities, ControlAdapter, ControlRequest, Mutation, Organization, ProductAdapter, ToolContext
from .auth import Identity, JWTVerifier, Principal
from .config import IDENTIFIER, ProductConfig, nonempty
from .errors import AuthenticationError, Forbidden, InvalidInput, SDKError, Unavailable
from .jsonutil import canonical, check_arguments, fingerprint
from .tools import ToolRegistry

VERSION = "0.7.0a2"
logger = logging.getLogger("badana_mcp.audit")


def identifier(value):
    if not isinstance(value, str) or not IDENTIFIER.fullmatch(value):
        raise InvalidInput()
    return value


def request_id(value=None):
    if value is None:
        return str(uuid4())
    try:
        return str(UUID(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise InvalidInput() from exc


def idempotency(value):
    if value is None:
        raise InvalidInput()
    return identifier(value)


def permission_set(value):
    if not isinstance(value, frozenset) or any(not isinstance(x, str) or not x.strip() or len(x) > 160 for x in value):
        raise Unavailable()
    return value


def valid_capabilities(caps):
    if not isinstance(caps, Capabilities) or not isinstance(caps.organizations, tuple):
        raise Unavailable()
    permission_set(caps.permissions)
    seen = set()
    for org in caps.organizations:
        if (not isinstance(org, Organization) or not isinstance(org.id, str) or not IDENTIFIER.fullmatch(org.id)
                or org.id in seen or not nonempty(org.name, 200)):
            raise Unavailable()
        permission_set(org.permissions)
        seen.add(org.id)
    return caps


def safe_result(value, max_bytes):
    try:
        if len(canonical(value)) > max_bytes:
            raise Unavailable()
        return deepcopy(value)
    except (TypeError, ValueError, RecursionError) as exc:
        raise Unavailable() from exc


def audit(principal, request, operation, outcome, organization=None):
    # No token, arguments, result, email, password or exception body.
    logger.info("sdk_access", extra={"sdk_issuer":principal.identity.issuer,
                "sdk_subject":principal.identity.subject, "sdk_client":principal.client_id,
                "sdk_request_id":request, "sdk_operation":operation, "sdk_outcome":outcome,
                "sdk_organization":organization})


class BadanaSDK:
    def __init__(self, config: ProductConfig, adapter: ProductAdapter, user_verifier: JWTVerifier,
                 *, control_adapter: ControlAdapter | None = None,
                 control_verifier: JWTVerifier | None = None, max_bytes: int = 1048576):
        self.config, self.adapter, self.user_verifier = config, adapter, user_verifier
        self.control_adapter, self.control_verifier = control_adapter, control_verifier
        if type(max_bytes) is not int or not 1024 <= max_bytes <= 10 * 1024 * 1024:
            raise ValueError("Invalid payload limit")
        self.max_bytes = max_bytes
        if (user_verifier.config.audience != config.audience
                or user_verifier.config.required_scope != config.access_scope):
            raise ValueError("User verifier must match the product audience and scope")
        if config.auth_profile == "obo" and control_adapter is not None:
            raise ValueError("OBO profile does not support control operations")
        if (control_adapter is None) != (control_verifier is None):
            raise ValueError("Control adapter and verifier must be provided together")
        if control_verifier:
            c, u = control_verifier.config, user_verifier.config
            if (c.audience != config.control_audience or c.required_scope != config.control_scope
                    or c.issuer != u.issuer or not c.allowed_subjects
                    or c.allowed_clients & u.allowed_clients):
                raise ValueError("Control verifier must use separate clients and known machine subjects")
        self.registry = ToolRegistry(config.product_slug)
        self.tool = self.registry.tool
        self.register_tool = self.registry.register

    def manifest(self):
        c = self.config
        return safe_result({"protocol_version":"1.0","sdk_version":VERSION,
                "product":{"slug":c.product_slug,"name":c.product_name},
                "service":{"slug":c.service_slug,"transport":"mcp","audience":c.audience,
                           "exchange_scope":c.access_scope,"mcp_path":c.mcp_path,
                           "capabilities_path":c.capabilities_path,
                           "requires_organization":c.requires_organization},
                "tools":[t.manifest() for t in self.registry.all()]}, self.max_bytes)

    async def authenticate(self, token, *, control=False):
        verifier = self.control_verifier if control else self.user_verifier
        if verifier is None:
            raise Forbidden()
        principal = await verifier.verify(token)
        self._live(principal)
        if not control and self.control_verifier and principal.identity.subject in self.control_verifier.config.allowed_subjects:
            raise AuthenticationError()
        return principal

    @staticmethod
    def _live(principal):
        if principal.expires_at <= time():
            raise AuthenticationError()

    async def _user(self, principal):
        self._live(principal)
        try:
            user = await self.adapter.resolve_user(principal.identity)
            if user is None:
                raise Forbidden()
            return user, valid_capabilities(await self.adapter.capabilities(user))
        except SDKError:
            raise
        except Exception as exc:
            raise Unavailable() from exc

    async def capabilities(self, token):
        principal = await self.authenticate(token)
        _, caps = await self._user(principal)
        if self.config.requires_organization:
            result = {"organizations":[{"id":o.id,"name":o.name,"permissions":sorted(o.permissions)}
                                      for o in caps.organizations]}
        else:
            result = {"permissions":sorted(caps.permissions)}
        self._live(principal)
        return safe_result(result, self.max_bytes)

    def _organization(self, caps, selected):
        if not self.config.requires_organization:
            if selected is not None:
                raise InvalidInput()
            return None
        identifier(selected)
        for org in caps.organizations:
            if org.id == selected:
                return org
        raise Forbidden()

    async def list_tools(self, token, *, organization=None):
        principal = await self.authenticate(token)
        _, caps = await self._user(principal)
        if self.config.requires_organization and organization is None:
            grants = [o.permissions for o in caps.organizations]
        else:
            org = self._organization(caps, organization)
            grants = [org.permissions if org else caps.permissions]
        self._live(principal)
        return safe_result([t.descriptor() for t in self.registry.all()
                if any(t.permissions <= g for g in grants)], self.max_bytes)

    async def call_tool(self, token, name, arguments, *, organization=None,
                        request=None, idempotency_key=None):
        principal = await self.authenticate(token)
        rid = request_id(request)
        tool = self.registry.get(name)
        try:
            if tool is None or (self.config.auth_profile == "obo" and not tool.read_only):
                raise Forbidden()
            if not isinstance(arguments, dict):
                raise InvalidInput()
            check_arguments(arguments)
            try:
                if len(canonical(arguments)) > self.max_bytes:
                    raise InvalidInput()
            except (TypeError, ValueError, RecursionError) as exc:
                raise InvalidInput() from exc
            arguments = deepcopy(arguments)
            tool.validate(arguments)
            user, caps = await self._user(principal)
            org = self._organization(caps, organization)
            if not tool.permissions <= (org.permissions if org else caps.permissions):
                raise Forbidden()
            if tool.read_only and idempotency_key is not None:
                raise InvalidInput()
            key = None if tool.read_only else idempotency(idempotency_key)
            context = ToolContext(principal, user, org, rid, key)
            if await self.adapter.authorize(context, tool.name, deepcopy(arguments)) is not True:
                raise Forbidden()
            self._live(principal)
            async def execute(ctx):
                if (not isinstance(ctx, ToolContext) or replace(ctx, transaction=None) != context):
                    raise Forbidden()
                self._live(principal)
                if await self.adapter.authorize(ctx, tool.name, deepcopy(arguments)) is not True:
                    raise Forbidden()
                return safe_result(await tool.handler(ctx, **deepcopy(arguments)), self.max_bytes)
            if tool.read_only:
                result = await execute(context)
            else:
                mutation = Mutation(fingerprint(["tool", self.config.service_slug, principal.identity.issuer,
                              principal.identity.subject]), key,
                              fingerprint([name, organization, arguments, principal.client_id]))
                result = await self.adapter.write_once(context, mutation, execute)
            result = safe_result(result, self.max_bytes)
            audit(principal, rid, name, "allow", organization)
            return result
        except SDKError:
            audit(principal, rid, name if tool else "unknown_tool", "deny", organization if isinstance(organization,str) and IDENTIFIER.fullmatch(organization) else None)
            raise
        except Exception as exc:
            audit(principal, rid, tool.name if tool else "unknown_tool", "error")
            raise Unavailable() from exc

    async def catalog(self, token):
        principal = await self.authenticate(token, control=True)
        try:
            result = await self.control_adapter.catalog(principal)
        except SDKError:
            raise
        except Exception as exc:
            raise Unavailable() from exc
        self._live(principal)
        # Reconstruct the contract; never pass arbitrary product fields or secrets.
        if not isinstance(result, dict) or not isinstance(result.get("organizations"), list):
            raise Unavailable()
        organizations, seen = [], set()
        for o in result["organizations"]:
            if not isinstance(o,dict) or not nonempty(o.get("name"),200) or not isinstance(o.get("roles"),list):
                raise Unavailable()
            oid = identifier(o.get("id"))
            if oid in seen:
                raise Unavailable()
            seen.add(oid)
            roles, role_ids = [], set()
            for r in o["roles"]:
                if not isinstance(r,dict) or not nonempty(r.get("name"),200):
                    raise Unavailable()
                role = identifier(r.get("id"))
                if role in role_ids:
                    raise Unavailable()
                role_ids.add(role)
                roles.append({"id":role,"name":r["name"]})
            organizations.append({"id":oid,"name":o["name"],"roles":roles})
        return safe_result({"organizations":organizations}, self.max_bytes)

    async def provision(self, token, body, *, request=None, idempotency_key=None):
        principal = await self.authenticate(token, control=True)
        rid = request_id(request)
        key = request_id(idempotency_key) if idempotency_key is not None else None
        if key is None or not isinstance(body,dict) or set(body) != {"operation","identity","payload","actor"}:
            raise InvalidInput()
        try:
            if len(canonical(body)) > self.max_bytes:
                raise InvalidInput()
        except (ValueError, TypeError, RecursionError) as exc:
            raise InvalidInput() from exc
        body = deepcopy(body)
        op, identity, payload, actor = (body[x] for x in ("operation","identity","payload","actor"))
        shapes = {"ensure_user":set(),"link_user":{"local_user_id"},"set_membership":{"organization_id","role"}}
        if (not isinstance(op,str) or op not in shapes or not isinstance(payload,dict) or set(payload) != shapes[op]
                or not isinstance(identity,dict) or set(identity) != {"issuer","subject"}
                or identity["issuer"] != self.user_verifier.config.issuer
                or not nonempty(identity["subject"])
                or identity["subject"] in self.control_verifier.config.allowed_subjects
                or not isinstance(actor,dict) or set(actor) != {"danapol_user_id"}):
            raise InvalidInput()
        for v in payload.values():
            identifier(v)
        actor_id = identifier(actor["danapol_user_id"])
        mutation = Mutation(fingerprint(["control",self.config.service_slug,principal.identity.issuer,
                             principal.identity.subject,principal.client_id]),key,fingerprint(body))
        req = ControlRequest(principal,op,Identity(identity["issuer"],identity["subject"]),
                             dict(payload),actor_id,rid,mutation)
        try:
            if await self.control_adapter.authorize(req) is not True:
                raise Forbidden()
            self._live(principal)
            uid = identifier(await self.control_adapter.provision_once(req))
            audit(principal,rid,op,"allow",payload.get("organization_id"))
            return {"status":"ok","user_id":uid}
        except SDKError:
            audit(principal,rid,op,"deny",payload.get("organization_id"))
            raise
        except Exception as exc:
            audit(principal,rid,op,"error")
            raise Unavailable() from exc
