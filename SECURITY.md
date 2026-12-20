# Security policy

The 0.x series is pre-release-quality software. Do not assume production certification, complete MCP conformance, or independently audited cryptography. Test your product adapter, network policy and identity-provider configuration before deploying.

Report security vulnerabilities privately through the repository's private vulnerability reporting feature if available, or contact the repository owner privately. Do not publish credentials, tenant data, access tokens, or exploit details in public issues.

Security boundaries:
- Product adapters own current business authorization, identity mapping and atomic mutations.
- Gateway grants and human approval remain gateway responsibilities. SDK JWT verification does not prove a separate browser approval.
- Dedicated machine credentials, restricted network paths and optional mTLS are required for sensitive backend access.
- JWKS is fetched only from configured trusted URLs. Key cache is bounded; rotate keys and keep tokens short-lived.
- Do not trust public manifest input as authority to grant access, or publish tenant information in it.
- Use application-level and ingress rate limits; per-process SDK admission limits are not a distributed limiter.

Keep dependencies updated and report the exact SDK version and minimal non-secret reproduction.

## Gateway proof (0.4.0)

Configure the product with the exact gateway issuer, exact HTTPS product origin and one to three trusted RSA public PEM keys. Keep the private key in the gateway's secret store, never in the SDK, provider or public repository. All protected HTTP endpoints reject missing/invalid proofs before returning metadata or business data. A delegated bearer token alone is insufficient. The signed JWT is distinct from user OAuth, with header typ `badana-gateway-proof+jwt`, a maximum 30-second lifetime, exact audience/method/target, SHA-256 of the JSON array of authorization, x-organization-id, x-request-id, idempotency-key, content-type and mcp-protocol-version headers (empty string if absent), and SHA-256 of raw body. The gateway must construct the proof after request serialization. Use HTTPS and do not log proofs or tokens. Exact captured requests can still be replayed during the short validity window; use private ingress/mTLS and durable mutation idempotency for higher assurance. SDK is not a distributed rate limiter. Deploy the signing gateway first, then upgrade products; configure the new public key before rotating the signer. Core APIs are local trusted-process calls and do not enforce HTTP proof themselves.

## Experimental standard gateway profile
The separate `OBOReadOnlyApplication` candidate has no signed-request body proof. It must not be exposed via public ingress or a shared proxy, must use actual trusted private peer identity and verified TLS with proxy-header rewriting disabled, and only supports read-only tenant-scoped tools. No fallback from the signed ASGI profile. See [standard gateway OBO](docs/standard-gateway-obo.md) for limitations and gates.
