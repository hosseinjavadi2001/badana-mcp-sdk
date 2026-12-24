# Changelog

## 0.7.0 — final distribution for the read-only OBO profile

- Preserve signed-profile defaults and product-owned authorization.
- Include the standard private TLS OBO transport, metadata-only scan credentials, versioned registration plans and controller-approved enrollment at startup or through the CLI.
- Enrollment requires a fresh deployment-controller signature matching the exact local manifest; a queued acknowledgement is not proof of registration.
- The previous 0.7.0a4 profile has passed live ChatGPT-to-ERP read acceptance. New products still require private TLS, dedicated discovery credentials, scoped exchange, real product authorization and acceptance; automatic production controller rollout and independent security review remain outstanding.
- No write or control operations in standard OBO; no automatic role grants or user creation.

## 0.7.0a4 — experimental prerelease

- Refine product-account linkage and standard gateway compatibility before the final 0.7.0 distribution.

## 0.7.0a3 — experimental prerelease

- Opt-in metadata-only discovery credential for Keycloak-backed Registry 1.40.0.
- Discovery can initialize and list reviewed tool schemas but never call a tool or access user/organization data.
- Store only a SHA-256 digest in the product; keep the high-entropy per-service bearer in Registry secret configuration. No fallback from consumer ingress tokens to product authorization.
- Signed profile remains unchanged. Live private TLS, gateway scope policy and product linkage must still be verified per deployment.

## 0.7.0a2 — experimental prerelease

- Explicit OBOSettings and product authorization profile matching the standard gateway: audience and scope are both service-slug-api.
- Tenant context via MCP tool arguments, authenticated organization discovery and product-owned membership/record authorization.
- Local registration plan, TLS-only OBO CLI serving and optional HTTP sidecar profile; no automatic registration or production activation.
- Preserve signed transport defaults and the original opt-in OBO header mode for existing a1 users.

## 0.7.0a1 — experimental prerelease

- Separate opt-in private read-only standard Keycloak OBO ASGI transport, no DanaPol dependency.
- Requires dedicated private HTTPS listener, exact actual gateway TCP peers, explicit per-user JWT and organization authorization; no public ingress or proxy-header rewriting.
- No write/control/provisioning or headless discovery; existing signed request profile remains the default and has no fallback.
- Offline CI only; real gateway compatibility and independent security review remain required before activation.

## 0.6.0

- ManagedConnection: three-setting authenticated bootstrap, bounded config cache, public-key discovery and rotation.
- Lazy managed ASGI integration isolates remote bootstrap failure from host startup; protected endpoints fail closed.
- `badana-mcp connect check/sync` validates configuration and imports draft tools.
- Manual configuration remains supported; old start signature can omit mobile for existing legacy links subject to server policy.

## 0.5.0

- ProductLinkClient.start requires the authenticated product account's mobile for durable cross-product identity mapping.
- Add authenticated, idempotent bind_existing_mobile for already completed legacy links. No product login policy changes.
- Preserve the signed product transport introduced in 0.4.0.

## 0.4.0

- Require pinned RS256 gateway proof on all protected ASGI endpoints, including private manifest; no unauthenticated fallback.
- Bind the proof to method, origin, exact target, authorization/organization/idempotency headers and body. Preserve product JWT and business authorization.
- Breaking transport configuration: provide GatewayProofVerifier (CLI: BADANA_GATEWAY_PROOF_ISSUER, BADANA_PRODUCT_ORIGIN, BADANA_GATEWAY_PUBLIC_KEY). Deploy signing gateway first.

## 0.3.0

- Add ProductLinkClient for server-authenticated, product-initiated DanaPol account connection and trusted manifest synchronization.
- Preserve the existing MCP token, tool and adapter contract. No automatic authorization or password handling.

## 0.2.1 (2026-12-03)

- Refresh the published project description with the expanded README, PyPI installation instructions and documentation links.
- Use absolute repository links and a portable architecture diagram for PyPI rendering.
- Keep package metadata, runtime version and CI aligned. No business logic changes.

## 0.2.0 (2026-12-03)

- MIT license and SPDX packaging metadata.
- Hardened JSON, JWT/JWKS, schema and ASGI request handling.
- Request timeouts, admission limits and separate liveness endpoint.
- Configurable, HTTPS-authenticated cross-language product sidecar.
- CLI for local manifest validation and standalone serving.
- Improved security and integration documentation; package smoke tests.

## 0.1.0

- Initial independent SDK, product and control adapters, signed JWT verification,
  tools-only MCP transport, manifest and SQLite transaction reference helper.
