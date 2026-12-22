# Registry-approved multi-product routing — reference contract (not rollout)

The supported gateway is agentic-community MCP Gateway & Registry 1.40.0.
The retired DanaPol broker is not required. The shared consumer authenticates
with Keycloak; the actual product resource has a distinct client/audience.
An operator still creates the product client and distributes its secret.
A product never receives Registry admin credentials.

The upstream 1.40.0 deployment uses static egress audience and private-host
allowlists in both the registry and auth-server. Do not clear these lists,
enable unrestricted private targets, or give all SMS users an ERP grant as a
substitute for a proper control plane.

The reference `badana_mcp.registry_policy` module validates an operator-approved
record independently of product implementation. Each registration binds a
canonical slug, exact HTTPS /mcp endpoint, product-specific audience and scope,
and reviewed read-only tool descriptors. It rejects a disabled or changed
route, another product's audience/endpoint, unexpected scope and unknown tool.
Two products use the same policy code. It does NOT create credentials, make
HTTP requests, become a user ACL, or update the running gateway.

Required Gateway integration (not implemented by this PR):
- Admin-only approval store with verified product ownership, registered OAuth
  client existence, no conflict with internal/admin audiences, uniqueness,
  optimistic concurrency, revocation and audit. Product-controlled registration
  metadata is a proposal, never the trusted approval.
- Read current approval at register/enable, discovery and every credentialed
  egress request; enforce exact endpoint/audience/scope/tool binding and fail
  closed if missing or revoked. Preserve SSRF hard-denies, IP-pinned DNS
  revalidation, private network isolation, TLS hostname verification, dedicated
  trusted CAs and no credential forwarding on redirect. This module is only
  one of those checks, not a replacement for them.
- Use the actual authenticated user for OBO and consult product-authoritative
  linked identity and current tenant/tool/record permission before returning
  tools or executing any operation. Do not copy users or assign hardcoded
  access to all authenticated consumers. Discovery bearer is metadata-only.
- Add a second independent product and exercise disable/revoke, wrong audience,
  DNS rebinding, tenant mismatch, unauthorized identity, panel denial and
  credential isolation, then use an exact tested Gateway build through Coolify.
  Until then the production static allowlists and disabled ERP route remain
  fail-closed. No per-app redeploy can be promised until this integration exists.
