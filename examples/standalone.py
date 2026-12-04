"""Run with: pip install -e '.[serve]' ; uvicorn examples.standalone:app --host 127.0.0.1

Example only: a read-only product with fixed sample data and exact subject mapping.
No password, signing key, privileged account, or actual service URL is embedded.
"""
import os

from badana_mcp import BadanaSDK, Capabilities, JWTConfig, JWTVerifier, Organization, ProductAdapter, ProductConfig
from badana_mcp.asgi import ASGIApplication
from badana_mcp.gateway import GatewayProofVerifier


class ExampleProduct(ProductAdapter):
    async def resolve_user(self, identity):
        return "sample-user" if identity.subject == os.environ["EXAMPLE_USER_SUBJECT"] else None

    async def capabilities(self, user):
        if user != "sample-user":
            return Capabilities()
        return Capabilities(organizations=(Organization("12","Example organization",frozenset({"projects.view"})),))

    async def authorize(self, context, tool, arguments):
        return (context.user == "sample-user" and context.organization is not None
                and context.organization.id == "12" and tool == "list_projects")


config = ProductConfig("example","Example product","example-erp")
verifier = JWTVerifier(JWTConfig.keycloak(
    issuer=os.environ["EXAMPLE_ISSUER"],audience=config.audience,
    required_scope=config.access_scope,
    allowed_clients=frozenset(os.environ["EXAMPLE_EXCHANGE_CLIENTS"].split(",")),
))
sdk = BadanaSDK(config,ExampleProduct(),verifier)


@sdk.tool(permissions=["projects.view"],read_only=True)
async def list_projects(context, limit: int = 10):
    """List projects in the selected organization."""
    return {"projects":[{"id":"p1","name":"Sample project"}][:max(0,min(limit,100))]}


app = ASGIApplication(sdk,allowed_hosts=os.environ.get("EXAMPLE_HOSTS","127.0.0.1:8000,localhost:8000").split(","),
    gateway_proof=GatewayProofVerifier(issuer=os.environ["BADANA_GATEWAY_PROOF_ISSUER"],
        audience=os.environ["BADANA_PRODUCT_ORIGIN"],public_keys=os.environ["BADANA_GATEWAY_PUBLIC_KEY"]))
