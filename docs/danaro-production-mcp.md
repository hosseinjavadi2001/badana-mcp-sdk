# Danaro production MCP integration — 2026-12-22

## Live contract

- MCP Gateway & Registry 1.40.0, Keycloak 26.8.2 (realm mcp-gateway); not DanaPol.
- Canonical Streamable HTTP MCP resource: https://mcp.badana.ir/danaro-erp
- Protected resource metadata: https://mcp.badana.ir/.well-known/oauth-protected-resource/danaro-erp
- Issuer: https://mcp.badana.ir/realms/mcp-gateway
- Approved Claude consumer: `badana-claude`, public authorization-code client, PKCE S256, exact callback `https://claude.ai/api/mcp/auth_callback`. No client secret, direct grants, or service account. SMS authentication remains separate from the product's login.
- Keycloak scope `badana-approved-consumer` supplies the signed `mcpgw_group_paths` claim for approved consumer clients. Group admission is not product authorization; ERP resolves its linked user, organization and permissions at tool execution.
- ERP sidecar: main SHA `2e4270b2f95f545633235c613dbd05a6ff0ef2ed`, SDK 0.7.0a4. No replacement of ERP's ordinary login.
- Registry route `/danaro-erp`: OBO exchange, audience/scope `danaro-erp-api`, approved group `danaro-erp-consumer`. Private HTTPS sidecar; no published sidecar port. Discovery credential is metadata-only.
- TLS verification is mandatory. Registry and Auth Server consume a combined public/private CA trust bundle via `SSL_CERT_FILE`. Coolify persists the mounted bundle and sidecar image; do not bypass certificate checks. Renew private TLS certificates before expiry.
- ERP profile readiness flag: `ERP_MCP_GATEWAY_READY=true` (Coolify runtime ENV); public ERP deployment separately tracked.

## Verified production evidence

| Check | Result |
| --- | --- |
| Registry native security rescan | 20 tools, zero findings, safe, no scan failure |
| SMS authentication and OAuth code exchange | Passed with actual linked user |
| Signed consumer token and OBO | Passed |
| Private TLS upstream / readiness | Passed |
| MCP initialize / tools/list | HTTP 200 / HTTP 200, 20 tools |
| Authorized organization list and projects read | Passed |
| Unauthorized organization request | Denied (JSON-RPC isError) |
| Missing / invalid bearer | HTTP 401 |
| Metadata-only token attempting organization data | Denied |

No customer data, OTP, credentials, or tokens are retained in this report. Actual Claude UI connection and ChatGPT connector onboarding are separate acceptance checks; the live authenticated protocol client test above does not claim either SaaS UI was tested.

## Add a product

Create a dedicated confidential product client and exchange audience/scope; issue credentials via an approved secret store. Deploy a private TLS MCP adapter with the SDK, implementing local user link and authorization. Approve the endpoint, CA, network destinations, OBO audience, access group and tool publication in Registry and gateway policy. Run discovery/security scan, real user read and unauthorized user/tenant tests, then enable the route. No changes to ERP code are required for an unrelated product. Current operator-managed host/audience policy is explicit; fully automatic Registry-driven policy reconciliation is not yet implemented. Never accept arbitrary network targets or audience values supplied by users.

## Rollback

Disable only the ERP route in Registry first. Restore prior Coolify compose from the protected pre-change backups on the host if necessary; revert only the affected sidecar/Registry/Auth Server deployment settings and redeploy via Coolify. Revoke the Claude client or its approved scope independently if needed. Do not remove shared users, alter ERP login, or touch Yarvis/AgentOS deployments.
