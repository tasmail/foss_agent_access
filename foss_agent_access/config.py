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
REGISTER_METHOD = f"{APP}.api.register"
DISCONNECT_METHOD = f"{APP}.api.disconnect"

MCP_PATH = API_PREFIX + MCP_METHOD
PRM_PATH = API_PREFIX + PRM_METHOD
ASM_PATH = API_PREFIX + ASM_METHOD
AUTHORIZE_PATH = API_PREFIX + AUTHORIZE_METHOD
CONSENT_PATH = API_PREFIX + CONSENT_METHOD
TOKEN_PATH = API_PREFIX + TOKEN_METHOD
REVOKE_PATH = API_PREFIX + REVOKE_METHOD
REGISTER_PATH = API_PREFIX + REGISTER_METHOD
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

# One scope: what the user may read, and drafts the user then submits in Desk. A requested scope is ignored (RFC 6749 3.3).
SCOPE = "agent"

CODE_TTL = 60
ACCESS_TTL = 60 * 60
REFRESH_TTL = 30 * 24 * 60 * 60
REFRESH_IDLE = 7 * 24 * 60 * 60
CONSENT_TTL = 10 * 60
# Limits (plan 6.4, D12): tool calls a minute per user and assistant, returned rows a day per grant (a call that starts
# under the limit may overshoot it by up to one result, 50 rows), and requests a minute per guest route: per address and,
# higher, for the whole site. A refresh with a well-formed token has a bucket of its own, so anonymous traffic cannot starve it.
CALLS_PER_MINUTE = 60
ROWS_PER_DAY = 5000
GUEST_PER_MINUTE = 600
GUEST_PER_IP_PER_MINUTE = 30
DRAFTS_PER_HOUR = 30
# Dynamic registration: per address an hour, and at most this many clients on a site (an administrator deletes old ones).
REGISTER_PER_HOUR = 20
MAX_CLIENTS = 10_000
DRAFT_KEY_TTL = 600

# Used refresh hashes remembered per grant for reuse detection (64 hex characters and a newline each). An older one is
# still refused, because only the current hash is accepted; it just no longer revokes the grant.
RETIRED_KEEP = 64
RETIRED_ENTRY = 65


@dataclass(frozen=True)
class Settings:
	"""What the OAuth layer reads of the site: the emergency switch of `Agent Access Settings` and the site's address
	(Frappe's `get_url()`), which is the issuer and the base of the MCP URL."""

	disabled: bool = False
	address: str = ""
