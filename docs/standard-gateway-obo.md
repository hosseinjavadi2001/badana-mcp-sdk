# Standard gateway OBO compatibility (0.7.0, read-only)

This profile is an independent opt-in transport for same-Keycloak delegated
JWTs through a standard MCP gateway, not a replacement for the signed-request
profile. The original ASGIApplication continues to require its pinned gateway
proof, including on manifest. No automatic fallback. No DanaPol deployment or
broker required by this profile.

Version-specific upstream reference: https://github.com/agentic-community/mcp-gateway-registry/blob/1.40.0/docs/obo-token-exchange.md .
The registry's runtime OBO exchanges the user's ingress JWT for an internal
product-audience JWT. The registry does not currently implement headless OBO
discovery for Keycloak. Do not solve this by mapping a shared machine principal
to a product user. Version 0.7.0a3 adds an opt-in metadata-only discovery credential compatible with the Registry's explicit bearer scan configuration. Manifest remains local CLI only. A scan token is never a user credential.

## Standard SDK wiring (0.7.0)

Set these variables for each product independently. Example only; the peer and
Host must match the actual deployment, not these placeholder addresses.

```dotenv
BADANA_PRODUCT_SLUG=example
BADANA_PRODUCT_NAME=Example
BADANA_SERVICE_SLUG=example-service
BADANA_OIDC_ISSUER=https://mcp.badana.ir/realms/mcp-gateway
BADANA_OBO_EXCHANGE_CLIENT=mcp-gateway-web
BADANA_ALLOWED_HOSTS=product.internal.example
BADANA_OBO_GATEWAY_PEERS=10.51.0.7
```

```python
from badana_mcp import OBOSettings

settings = OBOSettings.from_env()
sdk = settings.build_sdk(product_adapter)  # implement ProductAdapter in your product

@sdk.tool(permissions=["projects.read"], read_only=True)
async def list_projects(context, limit: int = 20):
    """List projects in the authorized organization."""
    return await product_adapter.list_projects(context.user, context.organization.id, limit)

app = settings.application(sdk)
```

The adapter must resolve the immutable (issuer, subject) mapping to an active
local account; membership, permissions and record access are checked against
the product on every call. Never map a service account, create a user
automatically or look up a tenant by a caller-provided identity claim.
The SDK sets both audience and required scope to `example-service-api`;
the issuer, exact exchange client, and canonical Keycloak JWKS endpoint are
explicit. Keycloak token lifetime must not exceed 300 seconds.

```sh
badana-mcp check --profile obo --sdk myproduct.mcp:sdk
badana-mcp obo-plan --sdk myproduct.mcp:sdk --upstream https://product.internal.example/mcp
badana-mcp serve --profile obo --sdk myproduct.mcp:sdk --host 10.51.0.8 --port 443 \
  --ssl-certfile /run/tls/cert.pem --ssl-keyfile /run/tls/key.pem
```

Alternatively use `--sidecar tools.toml` with the same profile plus the
documented private backend configuration. The backend credential is server
only, never an end-user identity. Control and write settings are rejected.
The plan is an operator-only JSON description, **not** a registry API payload:
review its target audience, scopes, upstream URL and descriptors and use the
supported registry workflow only after discovery requirements are resolved.
Never disable certificate verification to make the private listener work.

### MCP organization context

Call `badana_list_organizations` with `{}` to discover the current user's
authorized organization IDs and display names. For a product tool use:

```json
{"name":"list_projects","arguments":{"organization_id":"12","arguments":{"limit":20}}}
```

The explicit organization ID is required, including for single-organization
users; an optional header must agree if present. The wrapper is stripped before
the business handler; nested tenant/identity overrides remain rejected. Use self-contained inline
input schemas (no JSON Schema references) in the standard profile. The
original a1 direct OBO constructor with signed-profile config still supports
header-only selection for compatibility; prefer OBOSettings for new products.
Do not place a product's OBO application behind a public proxy.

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
The profile deliberately forbids writes, control, automatic user provisioning,
non-tenant-aware products and public manifest. No configuration or release
automation switches existing apps to this profile. All live user tools still
use the SDK's issuer, exclusive audience, allowed client, scope, expiry,
local identity, organization and per-tool record authorization. Caller-selected organization IDs are untrusted until the product checks membership.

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
   actual gateway preserves the MCP argument wrapper and that its own policy denies
   forbidden tools. Verify absence of writes/control in manifest.
4. Before enabling production tools, review the security boundaries and complete
   live acceptance for the product. The package release is not deployment approval.
   Existing 0.6.0 signed users are unaffected.

## Metadata-only Registry discovery (optional, 0.7.0a3)

The observed 1.40.0 Registry backend_oauth implementation supports an explicit bearer scan credential separately from runtime OBO: its Keycloak headless OBO fallback is unsupported. Create a unique credential per product in a trusted operator environment using Python `secrets.token_urlsafe(32)` prefixed by `bd-discovery-v1.`. Store only its SHA-256 lowercase hex digest in `BADANA_OBO_DISCOVERY_TOKEN_SHA256` in the product environment. Store the original only as the Registry's protected bearer scan credential. Do not send it to any consumer or log it. Rotate by replacing both values and restarting the isolated product listener. Leave the variable absent to disable discovery.

With the same private TLS/peer and Host restrictions, a discovery credential can initialize, ping and list static read-only descriptors. Every tools/call (including organization listing), capabilities and control route remains denied. No adapter user or organization lookup is performed during discovery. This does not imply the gateway runtime routes are correctly configured; verify the installed Registry uses OBO on every user call and does not forward the scan bearer.

In the Badana production realm, approved consumers use dedicated authorization-code clients (for example `badana-chatgpt`) with gateway audiences; the actual exchange requester is `mcp-gateway-web`. The latter is the **only** allowed product-token azp; never configure the Consumer client as a product exchange requester. Product tokens must exclusively target `<service-slug>-api`. An authenticated Keycloak subject without a local active product link has no product permissions. Existing product account linkage must be explicit and bind the immutable issuer/subject, never infer from a phone match.

## Deployment enrollment and FTMS onboarding

Install `badana-mcp-sdk[serve]==0.7.0`. Use the product's own adapter and a unique service slug (for FTMS, confirm the operator-assigned slug). The private upstream, dedicated discovery bearer, exact gateway peer and product audience must be provisioned by trusted infrastructure. Client credentials may be provisioned once by operators. The SDK derives its local tool manifest; the optional controller-signed `/run/badana-mcp/approved-enrollment.json` submits that manifest once on startup. A missing artifact does not register anything. A 202 acknowledgement is queued, not admission. Until the production controller is verified, use the existing controlled Registry registration workflow. The consumer uses the same shared endpoint `https://mcp.badana.ir/airegistry-tools/mcp`; no new plugin per product. Keep all business permissions in the destination product. Verify authorized and unauthorized users before enabling FTMS.
