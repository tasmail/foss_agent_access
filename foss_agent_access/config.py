"""Fixed values of the OAuth layer.

The lifetimes are decisions of the plan (D6), not settings. The paths are the routes of this app: every route that
may see one of our tokens or that issues one is listed here, so that nothing else has to guess a path.
"""

from dataclasses import dataclass

APP = "foss_agent_access"
API_PREFIX = "/api/method/"

MCP_METHOD = f"{APP}.mcp.handle"
PRM_METHOD = f"{APP}.api.protected_resource_metadata"
ASM_METHOD = f"{APP}.api.authorization_server_metadata"
AUTHORIZE_METHOD = f"{APP}.api.authorize"
CONSENT_METHOD = f"{APP}.api.consent"
TOKEN_METHOD = f"{APP}.api.token"
REVOKE_METHOD = f"{APP}.api.revoke"
DISCONNECT_METHOD = f"{APP}.api.disconnect"

MCP_PATH = API_PREFIX + MCP_METHOD
PRM_PATH = API_PREFIX + PRM_METHOD
ASM_PATH = API_PREFIX + ASM_METHOD
AUTHORIZE_PATH = API_PREFIX + AUTHORIZE_METHOD
CONSENT_PATH = API_PREFIX + CONSENT_METHOD
TOKEN_PATH = API_PREFIX + TOKEN_METHOD
REVOKE_PATH = API_PREFIX + REVOKE_METHOD
DISCONNECT_PATH = API_PREFIX + DISCONNECT_METHOD

# The two pages of a user (Frappe website pages in `www/`).
CONSENT_PAGE = "/assistant-consent"
CONNECTIONS_PAGE = "/assistant-connections"

WELL_KNOWN_PRM = "/.well-known/oauth-protected-resource"
WELL_KNOWN_ASM = "/.well-known/oauth-authorization-server"

# The routes a browser-based assistant may call (see `cors.py`): the metadata (also at the well-known paths, which the MCP
# path may follow, RFC 9728), the token and revoke routes and the MCP endpoint. Exactly these, nothing else.
CORS_PATHS = (
	PRM_PATH,
	ASM_PATH,
	TOKEN_PATH,
	REVOKE_PATH,
	MCP_PATH,
	WELL_KNOWN_PRM,
	WELL_KNOWN_PRM + MCP_PATH,
	WELL_KNOWN_ASM,
)

SCOPES = ("agent.read", "agent.draft")
DEFAULT_SCOPE = "agent.read"

CODE_TTL = 60
ACCESS_TTL = 60 * 60
REFRESH_TTL = 30 * 24 * 60 * 60
REFRESH_IDLE = 7 * 24 * 60 * 60
CONSENT_TTL = 10 * 60
# Used refresh hashes remembered per grant for reuse detection (64 hex characters and a newline each). An older one is
# still refused, because only the current hash is accepted; it just no longer revokes the grant.
# Limits (plan 6.4, D12): per user and assistant a minute, per grant a day, and per guest route a minute for the whole site.
CALLS_PER_MINUTE = 60
ROWS_PER_DAY = 5000
GUEST_PER_MINUTE = 120
LOG_RETENTION_DAYS = 90
RETIRED_KEEP = 64
RETIRED_ENTRY = 65


@dataclass(frozen=True)
class Settings:
	"""The two values of `Agent Access Settings` that the OAuth layer reads."""

	enabled: bool = False
	public_address: str = ""
