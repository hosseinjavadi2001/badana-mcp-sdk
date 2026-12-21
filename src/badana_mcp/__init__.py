"""Public API of the framework-independent Badana MCP SDK."""
from .adapters import Capabilities, ControlAdapter, ControlRequest, Mutation, Organization, ProductAdapter, ToolContext
from .auth import Identity, JWTVerifier, Principal
from .config import JWTConfig, ProductConfig
from .core import BadanaSDK, VERSION
from .settings import SDKSettings, OBOSettings
from .obo import OBOReadOnlyApplication
from .link import ProductLinkClient
from .gateway import GatewayProofVerifier
from .managed import ManagedConnection, ManagedConfiguration, ConfigurationError
from .errors import AuthenticationError, Conflict, Forbidden, InvalidInput, SDKError, Unavailable

__version__ = VERSION
__all__ = ["BadanaSDK","JWTConfig","JWTVerifier","ProductConfig","Identity","Principal",
           "Capabilities","Organization","ProductAdapter","ControlAdapter","ControlRequest",
           "Mutation","ToolContext","SDKError","AuthenticationError","Conflict","Forbidden",
           "InvalidInput","Unavailable","SDKSettings","OBOSettings","OBOReadOnlyApplication","ProductLinkClient","GatewayProofVerifier",
           "ManagedConnection","ManagedConfiguration","ConfigurationError"]
