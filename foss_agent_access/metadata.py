"""The metadata documents: protected resource (RFC 9728) and authorization server (RFC 8414), and the 401 challenge.

The issuer is the public address of the site (an origin, no path), so the metadata URL of RFC 8414 is the issuer plus
`/.well-known/oauth-authorization-server`, and `iss` (RFC 9207) is the same string.
"""

from urllib.parse import urlsplit

from foss_agent_access import config
from foss_agent_access.reply import forbidden, json_reply


def switched_off(was_enabled, enabled):
	"""Whether saving the settings turned the module off, which revokes every grant."""
	return bool(was_enabled) and not enabled


def normalize_public_address(value):
	"""`https://host[:port]` without a path, query, fragment or credentials; raises ValueError otherwise.

	One spelling per site: lower case, ASCII (an internationalised name is written in punycode), no trailing dot, and
	no port 0 or default port 443, so that the issuer and the resource compare as strings.
	"""
	text = (value or "").strip()
	try:
		parts = urlsplit(text)
		_ = parts.port
	except ValueError:
		raise ValueError("The public address is not a valid URL") from None
	if (
		parts.scheme != "https"
		or not parts.hostname
		or "@" in parts.netloc
		or parts.path not in ("", "/")
		or parts.query
		or parts.fragment
		or "#" in text
		or "?" in text
	):
		raise ValueError("The public address must be an https origin such as https://erp.example.com")
	host = parts.hostname
	if not host.isascii() or host.endswith(".") or parts.port in (0, 443):
		raise ValueError(
			"The public address must be written without a trailing dot, in ASCII (punycode for an international name) "
			"and without the port 0 or 443"
		)
	return f"https://{parts.netloc.lower()}"


def active_address(settings):
	"""The canonical public address when the module is switched on and set up, else None (the module is inert)."""
	if not settings.enabled:
		return None
	try:
		return normalize_public_address(settings.public_address)
	except ValueError:
		return None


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
	"""The reply of a metadata route: 403 while the module is off, else the document."""
	base = active_address(settings)
	if base is None:
		return forbidden()
	build = {"resource": protected_resource_metadata, "server": authorization_server_metadata}[kind]
	return json_reply(build(base))
