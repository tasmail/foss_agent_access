"""The assistants registered on this site: RFC 7591 dynamic client registration, public clients only.

Every client is public (token authentication `none`) and uses PKCE. A redirect URI is https, or http on a loopback host;
it matches as an exact string, and a loopback one also when only the port differs (RFC 8252 section 7.3). The name is
what the assistant says it is: the consent page marks it as unverified and shows where the user returns to.
"""

import json
import re
import secrets
import time
import unicodedata
from dataclasses import dataclass
from urllib.parse import urlsplit

from foss_agent_access import config
from foss_agent_access.metadata import active_address, off_reply
from foss_agent_access.reply import json_reply

LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
CLIENT_ID_PREFIX = "aac_"
MAX_CLIENT_ID = 512
MAX_URI = 2048
MAX_NAME = 140
MAX_REDIRECT_URIS = 10
_FORBIDDEN_CHARS = re.compile(r"[\x00-\x20\x7f\\]")


@dataclass(frozen=True)
class Client:
	client_id: str
	name: str
	redirect_uris: tuple


def new_client_id():
	return CLIENT_ID_PREFIX + secrets.token_urlsafe(16)


def _parts(uri):
	"""Split a URI, or return None for anything that is not a plain absolute URI."""
	if not isinstance(uri, str) or not uri or len(uri) > MAX_URI or _FORBIDDEN_CHARS.search(uri):
		return None
	try:
		parts = urlsplit(uri)
		_ = parts.port  # raises ValueError for a bad port
	except ValueError:
		return None
	if parts.scheme not in ("http", "https") or not parts.hostname or "@" in parts.netloc:
		return None
	return parts


def check_redirect_uri(uri):
	"""Return None when `uri` may be registered, else the reason."""
	parts = _parts(uri)
	if parts is None:
		return f"not a valid absolute http(s) URI: {str(uri)[:80]!r}"
	if not uri.isascii():
		return "a redirect URI must be ASCII (a host in its xn-- form, a path percent-encoded)"
	if "%" in parts.netloc:
		return "a redirect URI host must not be percent-encoded"
	if parts.fragment or "#" in uri:
		return "a redirect URI must not have a fragment"
	if "*" in parts.netloc:
		return "a redirect URI must not have a wildcard host"
	if parts.scheme == "http" and parts.hostname not in LOOPBACK_HOSTS:
		return "http is allowed only for a loopback host"
	return None


def find_client(client_id, store):
	"""The client for a `client_id` the assistant sent, or None. Never raises on odd input."""
	if (
		not isinstance(client_id, str)
		or not client_id.startswith(CLIENT_ID_PREFIX)
		or len(client_id) > MAX_CLIENT_ID
	):
		return None
	row = store.get_client(client_id)
	return Client(row["client_id"], row["name"], tuple(row["redirect_uris"])) if row else None


def _loopback_match(registered, requested):
	reg, req = _parts(registered), _parts(requested)
	if not reg or not req or reg.scheme != "http" or req.scheme != "http":
		return False
	if reg.hostname not in LOOPBACK_HOSTS or req.hostname != reg.hostname or req.fragment or "#" in requested:
		return False
	return reg.path == req.path and reg.query == req.query


def redirect_allowed(client, redirect_uri):
	"""Exact string match; a loopback URI also matches when only the port differs."""
	if not isinstance(redirect_uri, str) or len(redirect_uri) > MAX_URI:
		return False
	return redirect_uri in client.redirect_uris or any(
		_loopback_match(reg, redirect_uri) for reg in client.redirect_uris
	)


def origins(store):
	"""The https origins of every registered redirect URI: the browser origins allowed by CORS."""
	found = set()
	for uri in store.client_redirect_uris():
		parts = _parts(uri)
		if parts and parts.scheme == "https":
			host = f"[{parts.hostname}]" if ":" in parts.hostname else parts.hostname
			found.add(f"https://{host}" + (f":{parts.port}" if parts.port not in (None, 443) else ""))
	return found


def _invalid(code, description):
	return json_reply({"error": code, "error_description": description}, 400, no_store=True)


def _only(values, allowed):
	return isinstance(values, list) and bool(values) and all(value in allowed for value in values)


def register(body, store, now=None):
	"""RFC 7591: register a public client from its JSON metadata; 201 with the client information, or 400."""
	settings = store.get_settings()
	if active_address(settings) is None:
		return off_reply(settings)
	try:
		data = json.loads(body)
	except (ValueError, RecursionError):
		data = None
	if not isinstance(data, dict):
		return _invalid("invalid_client_metadata", "The body must be a JSON object")
	uris = data.get("redirect_uris")
	if (
		not isinstance(uris, list)
		or not 0 < len(uris) <= MAX_REDIRECT_URIS
		or len(set(map(str, uris))) != len(uris)
	):
		return _invalid(
			"invalid_redirect_uri", f"redirect_uris must be 1 to {MAX_REDIRECT_URIS} distinct URIs"
		)
	for uri in uris:
		problem = check_redirect_uri(uri)
		if problem:
			return _invalid("invalid_redirect_uri", problem)
	if data.get("token_endpoint_auth_method", "none") != "none":
		return _invalid(
			"invalid_client_metadata", "Only public clients are supported: token_endpoint_auth_method none"
		)
	if not _only(data.get("grant_types", ["authorization_code"]), ("authorization_code", "refresh_token")):
		return _invalid("invalid_client_metadata", "grant_types may be authorization_code and refresh_token")
	if not _only(data.get("response_types", ["code"]), ("code",)):
		return _invalid("invalid_client_metadata", "response_types may only be code")
	name = data.get("client_name", "")
	if not isinstance(name, str):
		return _invalid("invalid_client_metadata", "client_name must be a text")
	# Control, format, line-separator and combining characters (bidi overrides, zero-width, stacked marks) could
	# disguise the name on the consent page.
	name = "".join(c for c in name if unicodedata.category(c) not in ("Cc", "Cf", "Zl", "Zp", "Mn"))
	name = name.strip()[:MAX_NAME]
	if store.count_clients() >= config.MAX_CLIENTS:
		store.delete_unused_clients(time.time() if now is None else now)
	if store.count_clients() >= config.MAX_CLIENTS:
		return json_reply(
			{
				"error": "temporarily_unavailable",
				"error_description": "This site has registered too many clients",
			},
			503,
			no_store=True,
		)
	client_id, name = new_client_id(), name or urlsplit(uris[0]).hostname
	store.add_client(client_id, name, uris)
	return json_reply(
		{
			"client_id": client_id,
			"client_name": name,
			"redirect_uris": uris,
			"token_endpoint_auth_method": "none",
			"grant_types": ["authorization_code", "refresh_token"],
			"response_types": ["code"],
		},
		201,
		no_store=True,
	)
