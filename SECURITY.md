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
