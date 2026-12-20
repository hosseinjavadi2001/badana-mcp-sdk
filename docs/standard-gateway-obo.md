# Standard gateway OBO compatibility (experimental, read-only)

This candidate is an independent opt-in transport for same-Keycloak delegated
JWTs through a standard MCP gateway, not a replacement for the signed-request
profile. The original ASGIApplication continues to require its pinned gateway
proof, including on manifest. No automatic fallback. No DanaPol deployment or
broker required by this candidate.

Version-specific upstream reference: https://github.com/agentic-community/mcp-gateway-registry/blob/1.40.0/docs/obo-token-exchange.md .
The registry's runtime OBO exchanges the user's ingress JWT for an internal
product-audience JWT. The registry does not currently implement headless OBO
discovery for Keycloak. Do not solve this by mapping a shared machine principal
to a product user. Register/discover the reviewed read-only tool metadata through
a supported operator-only mechanism, or leave this integration disabled until
a separate, scoped discovery contract is supported. Manifest is local CLI only
in this profile. A static discovery token is not a user credential.

## Candidate wiring

```python
from badana_mcp.obo import OBOReadOnlyApplication

# sdk is an existing BadanaSDK with a dedicated product audience/scope,
# exact Keycloak issuer, trusted JWKS, explicit allowed exchange client IDs,
# product-owned identity mapping, per-organization permissions, read-only tools.
app = OBOReadOnlyApplication(
    sdk, allowed_hosts=["product.internal.example"],
    trusted_gateway_peers=["10.51.0.7"],
)
```

These example addresses are placeholders, not actual infrastructure. Use a
dedicated private HTTPS listener with verified TLS, no public proxy route,
explicit gateway-only network ACLs, exact actual TCP peer IPs and ASGI server
proxy-header rewriting disabled (e.g. Uvicorn --no-proxy-headers). Do not use
the IP of a shared public reverse proxy. Do not trust X-Forwarded-For or
X-Forwarded-Proto. Exact peer matching supplements independent JWT validation;
it does not itself enforce the network deployment. If the gateway cannot
reach this private listener with valid TLS and a stable verified peer,
do not enable this profile.

Unlike the signed profile, OBO bearer authorization does not prove a specific
request body, target or human approval. A bearer can be replayed until expiry.
The candidate deliberately forbids writes, control, automatic user provisioning,
non-tenant-aware products and public manifest. No configuration or release
automation switches existing apps to this profile. All live user tools still
use the SDK's issuer, exclusive audience, allowed client, scope, expiry,
local identity, organization and per-tool record authorization. Caller-selected
X-Organization-ID is untrusted until the product checks membership.

## Required live acceptance before use

1. Confirm real installed gateway OBO and Keycloak exchange configuration;
   verify the target product audience is exclusive, exact exchanged client
   identity and required scope, and user subject is preserved. No wildcard
   grants, no forwarded ingress bearer and no user mapping for service accounts.
2. Confirm a supported discovery workflow (Keycloak headless OBO is absent in
   1.40.0), exact direct upstream path and private peer/TLS configuration.
3. Two non-admin principals: initialize, list, allowed read, wrong workspace,
   omitted organization, wrong audience/client/scope/issuer, expired token,
   disabled membership and direct external access denied. Verify that the
   actual gateway forwards organization context and that its own policy denies
   forbidden tools. Verify absence of writes/control in manifest.
4. No production enablement or publication of live tools before independent
   security review and live test. The experimental alpha package can be released for isolated testing only. Existing 0.6.0 signed users unaffected.
