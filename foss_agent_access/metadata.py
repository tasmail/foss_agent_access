"""The metadata documents: protected resource (RFC 9728) and authorization server (RFC 8414), and the 401 challenge.

The issuer is the address of the site (Frappe's `get_url()` as an https origin, no path), so the metadata URL of RFC 8414
is the issuer plus `/.well-known/oauth-authorization-server`, and `iss` (RFC 9207) is the same string.
"""

from urllib.parse import urlsplit

from foss_agent_access import config
from foss_agent_access.reply import forbidden, json_reply

OFF = "Assistant access is switched off on this site (Agent Access Settings)"
NO_HTTPS = (
	"Assistant access needs the site's https address without a port, but Frappe gives {0}: set host_name in "
	"site_config.json to https://<the site's domain>:443 (Frappe drops :443) or turn on restart_supervisor_on_update"
)


def site_address(url):
	"""`https://host`, lower case, without a path; None when the address is not https or names a port other than 443
	(Frappe adds the web server's port to `get_url()` unless `host_name` is set or the bench restarts by supervisor)."""
	try:
		parts = urlsplit((url or "").strip())
		port = parts.port
	except ValueError:
		return None
	if parts.scheme != "https" or not parts.hostname or "@" in parts.netloc or port not in (None, 443):
		return None
	return f"https://[{parts.hostname}]" if ":" in parts.hostname else f"https://{parts.hostname}"


def active_address(settings):
	"""The site's address when the module is on and the site is on https, else None (the module is inert)."""
	return None if settings.disabled else site_address(settings.address)


def off_reply(settings):
	"""The 403 of every route while the module is inert, with the reason."""
	return forbidden(OFF if settings.disabled else NO_HTTPS.format(settings.address[:200] or "unknown"))


def resource_url(base):
	return base + config.MCP_PATH


def protected_resource_metadata(base):
	return {
		"resource": resource_url(base),
		"authorization_servers": [base],
		"scopes_supported": list(config.SCOPES),
		"bearer_methods_supported": ["header"],
	}


def authorization_server_metadata(base):
	return {
		"issuer": base,
		"authorization_endpoint": base + config.AUTHORIZE_PATH,
		"token_endpoint": base + config.TOKEN_PATH,
		"revocation_endpoint": base + config.REVOKE_PATH,
		"revocation_endpoint_auth_methods_supported": ["none"],
		"response_types_supported": ["code"],
		"grant_types_supported": ["authorization_code", "refresh_token"],
		"code_challenge_methods_supported": ["S256"],
		"token_endpoint_auth_methods_supported": ["none"],
		"client_id_metadata_document_supported": True,
		"authorization_response_iss_parameter_supported": True,
		"scopes_supported": list(config.SCOPES),
	}


def www_authenticate(base, token_rejected=False):
	"""The challenge of a 401 at the MCP endpoint; `error` only when a token was sent and refused (RFC 6750)."""
	parts = [f'resource_metadata="{base + config.PRM_PATH}"', f'scope="{config.DEFAULT_SCOPE}"']
	if token_rejected:
		parts.insert(0, 'error="invalid_token"')
	return "Bearer " + ", ".join(parts)


def scope_challenge(base, scope):
	"""The challenge of a 403 for a token whose grant lacks a scope (RFC 6750)."""
	return f'Bearer error="insufficient_scope", scope="{scope}", resource_metadata="{base + config.PRM_PATH}"'


def unauthorized(base, token_rejected=False):
	"""A 401 at the MCP endpoint; the module being off is a 403 and never reaches here."""
	reply = json_reply({"error": "invalid_token" if token_rejected else "unauthorized"}, 401, no_store=True)
	reply.headers["WWW-Authenticate"] = www_authenticate(base, token_rejected)
	return reply


def document_reply(kind, settings):
	"""The reply of a metadata route: 403 while the module is inert, else the document."""
	base = active_address(settings)
	if base is None:
		return off_reply(settings)
	build = {"resource": protected_resource_metadata, "server": authorization_server_metadata}[kind]
	return json_reply(build(base))
