"""CORS for browser-based assistants, on our own routes only and for exact registered origins.

The origins are the https origins of the registered redirect URIs. Credentials are never allowed. Frappe's site-wide
`allow_cors` is not touched; when it lists the same origin the browser sees two headers, so do not list it there.
"""

from foss_agent_access import clients, config

ALLOWED_HEADERS = "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Session-Id"
EXPOSED_HEADERS = "WWW-Authenticate, Mcp-Session-Id"


def is_our_path(path):
	return path in config.CORS_PATHS


def headers_for(origin, path, allowed_origins, preflight=False):
	"""The CORS headers for a request, or {} when the origin is not registered or the route is not ours."""
	if not isinstance(origin, str) or origin not in allowed_origins or not is_our_path(path):
		return {}
	headers = {"Access-Control-Allow-Origin": origin, "Access-Control-Expose-Headers": EXPOSED_HEADERS}
	if preflight:
		headers.update(
			{
				"Access-Control-Allow-Methods": "GET, POST, OPTIONS",
				"Access-Control-Allow-Headers": ALLOWED_HEADERS,
				"Access-Control-Max-Age": "600",
			}
		)
	return headers


def add_headers(response, request):
	"""`after_request` hook: on our routes always `Vary: Origin`; the CORS headers while the module is on."""
	if response is None or not is_our_path(request.path):  # Frappe passes no response after an HTTP exception
		return
	response.headers.add("Vary", "Origin")
	origin = request.headers.get("Origin")
	if not origin:
		return
	from foss_agent_access import metadata, store

	frappe_store = store.FrappeStore()
	if metadata.active_address(frappe_store.get_settings()) is None:
		return
	allowed = clients.origins(frappe_store)
	for name, value in headers_for(origin, request.path, allowed, request.method == "OPTIONS").items():
		response.headers[name] = value
