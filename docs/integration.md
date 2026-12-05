# SDK integration contract (v1)

The installable core is independent of every web framework and database. Product adapters may use async DB libraries, sync bridges supplied by the host application, or a private authenticated service API. This library never imports Django/FastAPI/FastMCP. The optional ASGI adapter is plain ASGI 3. If an application uses a different language, deploy a Python integration service with the SDK and implement the adapter against a private authenticated product API; the product must enforce resource permissions again and authenticate the service. The optional HTTPProductAdapter and HTTPControlAdapter implement a fixed HTTPS [sidecar protocol](sidecar.md).

## Registration and authentication

ProductConfig(product_slug, product_name, service_slug) produces deterministic service-slug-api audience and service-slug:access scope. Configure Keycloak's token exchange with the dedicated audience and authorized gateway client IDs. Use JWTConfig.keycloak(...) or explicit issuer/JWKS URL. Trust URLs are deployment configuration, never fetched from untrusted token claims. Use one SDK/verifier instance per ASGI event loop. Key rotation: cache a bounded JWKS for 300 seconds by default; unknown kid refreshes are rate limited, expired cache cannot be used if refresh fails. Default maximum token lifetime is 300 seconds (configurable); expiration is enforced strictly at the SDK boundary. No token minting or identity-provider administrative credential is included.

Public Manifest matches the DanaPol v1 contract; include only public non-secret tool definitions. Tools support explicit JSON Schema Draft 2020-12 or conservative inference (str/int/float/bool/None, list, dict[str,T], union, Literal). Async functions only, first positional parameter is ToolContext. Inferred schemas reject unknown properties. Tool registry freezes when ASGI is created. Names are namespaced by the gateway, not SDK. Schema references are resolved only from the provided schema/registry, never remote URLs. Tenant IDs and protected input keys are rejected recursively; use context.organization and request headers from the authenticated gateway, not tool arguments.

## ProductAdapter (required)

- resolve_user(identity): exact issuer+subject, return an active local account or None. Never automatically match by email.
- capabilities(user): Capabilities(permissions=frozenset(...), organizations=(Organization(id, name, frozenset(...)), ...)). For tenant-aware products, only per-organization permissions count.
- authorize(context, tool, arguments): must return literal True after checking the product's current account, membership, operation and record-specific access. Check again in transaction for writes; read queries must also be scoped by user/organization.
- ready(): optional health check of actual dependencies; default returns True. Override in production.
- write_once(context, mutation, execute): default denies. Implement only if the product can guarantee persistent atomic idempotency.

ASGI request headers: Authorization: Bearer delegated_token, X-Organization-ID for tenant-aware tools, X-Request-ID (UUID), Idempotency-Key for writes. MCP initialize/list need a valid user token. Listing without an organization returns the union of tools with permissions in at least one active membership; call always requires an exact organization for tenant-aware products. Direct core calls use the same permission checks. Tools return JSON-compatible data; the ASGI wrapper returns MCP structuredContent. Non-dict values are wrapped under value.

## Write semantics

A Mutation contains namespace, key and fingerprint, bound to service, identity, client, tool, organization and arguments. Store a unique (namespace,key) row in the same transaction as the business mutation. Under transaction lock revalidate membership and authorization; if the same fingerprint was committed return prior result, if different reject Conflict. Execute callback with a transaction-bound context, e.g. dataclasses.replace(context, transaction=tx). Commit both business change and result atomically. No default cache-based writes. If the business operation calls an external system, use a transactional outbox with a downstream idempotency guarantee; this library cannot guarantee exactly-once effects across independent systems. The optional SQLiteIdempotency helper demonstrates a single SQLite transaction; use its transaction context manager or caller BEGIN IMMEDIATE, no commits inside the callback, explicit rollback on error, and does not implement external effects or concurrency across multiple databases.

## Optional control plane

Configure separate JWTVerifier for config.control_audience and config.control_scope. Require exact allowed machine client IDs, pinned service-account subject(s), same issuer as the user verifier, disjoint client allowlists. Configure an explicit ControlAdapter. Product must independently validate machine scope and delegated administrative policy; actor metadata is only an audit claim by the trusted control service, not an independently authenticated human administrator.

Catalog returns {"organizations":[{"id":"12","name":"Organization A","roles":[{"id":"viewer","name":"Viewer"}]}]}. No roles outside delegated assignment bounds.

Provisioning receives:

```json
{
  "operation": "set_membership",
  "identity": {"issuer":"https://identity.example/realms/example","subject":"KEYCLOAK_SUB"},
  "payload": {"organization_id":"12","role":"viewer"},
  "actor": {"danapol_user_id":"1"}
}
```

Idempotency-Key is a UUID. Other operations: ensure_user with empty payload; link_user with {"local_user_id":"45"}. ControlAdapter.authorize(request) checks delegated administrative policy. ControlAdapter.provision_once(request) performs the transaction and persistent replay check, rechecks permission, rejects identity collisions and role escalation, and returns a string local user ID. Never accept automatic matching by email/username. Return {"status":"ok","user_id":"45"} on success. Use Conflict/Forbidden/InvalidInput for rejected cases. A product requiring independently authenticated human approval must disable this machine path until it supports that protocol.

## Framework integration

Call sdk.capabilities, sdk.list_tools, sdk.call_tool, sdk.catalog and sdk.provision from any host framework; provide raw bearer token and validated request context. No reliance on globals. Async functions can be exposed by any ASGI-capable application or mounted behind a dedicated reverse proxy. Do not mix async event loops with one verifier instance. Framework-specific middleware and ORM implementations are deliberately outside the core. For WSGI-only apps run a separate integration process or use an application-owned async bridge with a persistent loop.

## Runtime safety and configuration

SDKSettings.from_env is an opt-in loader; the core does not read process environment. ASGIApplication has per-process admission limits (64 by default) and total request timeout (30 seconds). These are not distributed rate limits. Configure ingress timeouts and concurrency with your proxy/server. A timeout during a write may be ambiguous; reconcile and retry only with the same idempotency key. A synchronous blocking product adapter can still block the event loop: use async I/O or a product-owned worker/transaction bridge.

## Deployment checklist

- HTTPS and explicitly allowed Host; default deny browser Origin.
- Network isolation/mTLS and bounded ingress timeouts. Do not expose delegated token to external requests.
- Make the adapter's user lookup, business permission check, and transaction logic live and tenant-scoped.
- Confirm health readiness and public manifest; register product and import reviewed tools in gateway.
- Activate reviewed tools and configure client publication and user grants in gateway.
- Test real delegated user JWT, wrong issuer/audience/client, revoked membership, cross-tenant access, control token separation, approval and persistent retries.
- The project is licensed under MIT. Package publication is a separate release decision.

References: RFC 8693, RFC 8725, MCP specification 2025-11-25 Streamable HTTP, ASGI 3.0.

## Product-initiated connection (0.3.0)

The optional synchronous `ProductLinkClient(origin, client_id, product_secret)` is framework-independent. Use it only from a backend with an authenticated local session. The origin is the exact HTTPS DanaPol dashboard/broker origin, not the MCP gateway URL. The public PKCE client ID and separate 256-bit product trust secret are generated in DanaPol's operator dashboard. Never expose the secret to browsers or use it as an OAuth client secret. 

1. On deployment, call `sync_manifest()` to have DanaPol fetch the explicitly configured product origin. First connection also triggers initial discovery if the service is absent. New or changed tools remain inactive pending operator review.
2. Generate a fresh random OAuth state and S256 verifier/challenge, persist the state hash and verifier bound to the currently authenticated immutable local user ID, with a five-minute expiry. Call `start(local_subject=str(user.id), display_name=..., redirect_uri=..., state=..., code_challenge=...)`. Only send the returned handoff URL to the browser. Do not send passwords, national IDs, or product session tokens.
3. The user reviews the connection; Keycloak authenticates using the DanaPol OIDC broker and returns to the exact registered product callback. Consume the local one-time state and exchange the code with the original verifier. Independently validate the Keycloak token signature, issuer, exclusive resource audience, client, scope and expiration as before.
4. Call `complete(local_subject=..., state=..., keycloak_subject=verified_sub, issuer=verified_issuer)`. Persist the local identity link only if this succeeds; then use the existing enrollment endpoint to obtain a product-scoped grant. Never reassign existing or inactive mappings. Existing MCP authorization remains authoritative.

The SDK never creates users or sessions by itself. DanaPol and Keycloak handle their central identity/session; the product retains its own user and permissions. Do not link users across products by matching names/emails. Async applications should call the synchronous client in a bounded thread executor or adapt its authenticated HTTP contract.


## Shared mobile identity (0.5.0)

Call start with the local account's mobile from the trusted backend, never the request body or a chatbot. DanaPol normalizes the number and resolves the existing central identity regardless of session state. The product owns authentication and data accuracy. An existing account with a different stored identity or phone is rejected for reconciliation. Before onboarding another product, backfill the old local mappings using bind_existing_mobile(local_subject=..., mobile=..., keycloak_subject=...). This does not create links or permissions. Do not log request payloads containing mobile numbers.

## Managed bootstrap (0.6.0)

Prefer ManagedConnection.from_env with DANAPOL_URL, DANAPOL_CLIENT_ID, DANAPOL_CLIENT_SECRET. A registered draft can fetch public metadata before user login is enabled; credentials are scoped to that provider and never supplied to an OAuth or product tool endpoint. Use connection.application(factory) to create a lazily configured ASGI app. The factory must use configuration.product and configuration.verifier() and register the same deterministic tool set on refresh. Use configuration() in synchronous account-link logic. No automatic fallback to unsigned requests; manual configuration still works. For onboarding, pre-register the product in DanaPol, deploy, run badana-mcp connect check and connect sync, then have an operator configure and publish the draft tools.