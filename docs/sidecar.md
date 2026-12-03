# Cross-language sidecar protocol (v1)

The sidecar exposes the ordinary DanaPol SDK endpoints and talks to a product backend written in any language. It is optional and does not add a web framework dependency. The backend must implement the following small private API. This is a new bridge protocol, **not** an existing feature of arbitrary products.

## Trust boundaries

The SDK first validates the original gateway JWT (issuer, exclusive audience, client ID, subject, access scope, signature, expiration). The backend receives verified identity metadata over a separately authenticated service channel. It does **not** receive the original JWT or credentials of the gateway. The backend must verify the sidecar's service credential and restrict it to the exact product, data-plane routes, and approved operations. The control route credential must be distinct and limited to control routes. Never trust these identity fields from public clients, and never expose these routes on an unauthenticated public API. Prefer private network plus mTLS; TLS hostname and CA verification remain mandatory. Static bearer credentials in the CLI are examples of service credentials; rotate them, restrict them at the backend, and inject via a secret manager. Python code can supply an async token provider for short-lived service credentials instead.

Origin, TLS context and tool definitions are trusted deployment configuration. Requests cannot change the destination, URL, service credential or headers. Redirects, ambient proxies, compression and automatic retries are disabled. The backend must reject oversized or malformed requests. On authorization or network failure, access fails closed.

## Quick start

1. Implement the API below in the product language, with tenant-scoped queries.
2. Install the SDK with the serve extra. Set environment variables from examples/sidecar.env.example using your deployment configuration.
3. Define tool names, descriptions, permissions, read-only flags and input schema in a local TOML file (examples/sidecar.toml).
4. Run badana-mcp check --sidecar path/to/tools.toml, then badana-mcp serve --sidecar path/to/tools.toml --host 127.0.0.1.
5. Put the sidecar behind a TLS reverse proxy, register its origin in DanaPol, inspect its Manifest, grant user access and test real delegated tokens.

BADANA_BACKEND_ALLOW_WRITES defaults to false. BADANA_CONTROL_ENABLED defaults to false. Enable them only after the backend implements the corresponding atomic operations. Use a distinct BADANA_BACKEND_CONTROL_TOKEN and exact BADANA_CONTROL_CLIENTS and BADANA_CONTROL_SUBJECTS for control.

## Backend endpoints

All operations are POST to /api/badana/bridge/v1/<operation>, application/json, Authorization: Bearer <service credential>. Success is HTTP 200 with a JSON object; explicit denial 403, conflict 409, validation 400/422. Authentication failures, unexpected statuses, malformed results, and timeouts fail closed. No API accepts arbitrary URLs.

| Operation | Request body | Response |
| --- | --- | --- |
| ready | {} | {"ready":true} |
| resolve | {"identity":{"issuer":"...","subject":"..."}} | {"user_id":"45"} or {"user_id":null} |
| capabilities | {"identity":{...},"user_id":"45"} | {"permissions":[],"organizations":[{"id":"12","name":"Example","permissions":["projects.view"]}]} |
| authorize | Context below | {"allowed":true} |
| execute | Context plus mutation (null for read) | {"result":{...}} |
| control/catalog | {"principal":{...}} | {"organizations":[{"id":"12","name":"Example","roles":[{"id":"viewer","name":"Viewer"}]}]} |
| control/authorize | Control body below | {"allowed":true} |
| control/provision | Control body below | {"user_id":"45"} |

### Tool context

```json
{
  "principal": {
    "identity":{"issuer":"https://identity.example/realms/example","subject":"user-id"},
    "client_id":"https://gateway.example/mcp",
    "scopes":["example-erp:access"],
    "expires_at":1796215145
  },
  "user_id":"45",
  "organization_id":"12",
  "request_id":"550e8400-e29b-41d4-a716-446655440000",
  "tool":"list_projects",
  "arguments":{"limit":20}
}
```

Backend must verify mapping of exact identity to active user ID, current membership, tool permission and record access, including on execute. Compare token expiry against current time. Do not treat user_id or organization_id as authorization. Map tool names to an explicit handler registry; do not evaluate arbitrary code or concatenate SQL. For read-only execute, mutation is null. For an explicitly enabled write, mutation is an object containing namespace, key and fingerprint. The backend checks the operation against its own read/write policy, rechecks business permission, then atomically persists business mutation and idempotency record with unique namespace+key. A matching fingerprint returns prior result; a different fingerprint returns 409. Validate binding to actual request data on the backend, and enforce idempotency before replaying. No exactly-once promise for external side effects; use transactional outbox or downstream deduplication. Never use a separate sidecar-local DB as the sole record of a remote business mutation.

### Control context

```json
{
  "principal":{"identity":{"issuer":"https://identity.example/realms/example","subject":"machine-id"},"client_id":"product-admin","scopes":["example-erp:control"],"expires_at":1796215145},
  "operation":"set_membership",
  "identity":{"issuer":"https://identity.example/realms/example","subject":"target-user"},
  "payload":{"organization_id":"12","role":"viewer"},
  "actor_id":"1",
  "request_id":"550e8400-e29b-41d4-a716-446655440000",
  "mutation":{"namespace":"opaque","key":"uuid","fingerprint":"opaque"}
}
```

Only ensure_user, link_user and set_membership are valid. The backend must authenticate the separate control service credential, verify the expected machine principal and scope, and check its delegated administrative bounds. Actor ID is audit metadata, not human authentication. Reject role escalation, identity collisions, implicit email/username linking and invalid tenants. Persist idempotency in the same transaction. A successful provisioning call does not grant central AI access automatically.

## Python API

```python
from badana_mcp.sidecar import BackendClient, HTTPProductAdapter

backend = BackendClient("https://private-api.example", service_token_provider)
adapter = HTTPProductAdapter(backend, allow_writes=False)
# Pass adapter to BadanaSDK as usual, then:
adapter.register_tool(
    sdk, name="list_projects", description="List projects",
    permissions=["projects.view"], read_only=True,
    input_schema={"type":"object","additionalProperties":False},
)
```

No product-specific backend or production integration has been automatically deployed. The sidecar is tested with mocked HTTPS backend responses and the existing MCP integration tests. Use the actual backend and identity provider for end-to-end testing.
