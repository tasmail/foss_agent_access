"""The assistants this site knows: the pinned list in the code plus the clients an administrator added.

Every client is public (token authentication `none`) and uses PKCE. Redirect URIs match as exact strings; a client flagged
`loopback` also matches a loopback `http` URI that differs only in the port (RFC 8252 section 7.3).
"""

import re
import secrets
from dataclasses import dataclass
from urllib.parse import urlsplit

from foss_agent_access import known_assistants

LOOPBACK_HOSTS = ("127.0.0.1", "::1", "localhost")
CLIENT_ID_PREFIX = "aac_"
MAX_CLIENT_ID = 512
MAX_URI = 2048
MAX_NAME = 140
_FORBIDDEN_CHARS = re.compile(r"[\x00-\x20\x7f\\]")


@dataclass(frozen=True)
class Client:
	client_id: str
	name: str
	redirect_uris: tuple
	loopback: bool = False
	pinned: bool = False
	added_by: str = ""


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


def check_redirect_uri(uri, loopback):
	"""Return None when `uri` may be registered, else the reason. Used for the pinned list and for administrators."""
	parts = _parts(uri)
	if parts is None:
		return f"not a valid absolute http(s) URI: {str(uri)[:80]!r}"
	if parts.fragment or "#" in uri:
		return "a redirect URI must not have a fragment"
	if "*" in parts.netloc:
		return "a redirect URI must not have a wildcard host"
	if parts.scheme == "http" and not (loopback and parts.hostname in LOOPBACK_HOSTS):
		return "http is allowed only for a loopback host of a client marked loopback"
	return None


def validate_registration(name, redirect_uris, loopback):
	"""Raise ValueError when an administrator-added client is not acceptable."""
	if not isinstance(name, str) or not name.strip() or len(name) > MAX_NAME:
		raise ValueError("The name is required and at most 140 characters")
	if name.strip().casefold() in {
		entry["name"].strip().casefold() for entry in known_assistants.KNOWN_ASSISTANTS
	}:
		raise ValueError("The name belongs to a known assistant")
	if not redirect_uris:
		raise ValueError("At least one redirect URI is required")
	if len(set(redirect_uris)) != len(redirect_uris):
		raise ValueError("A redirect URI is listed twice")
	for uri in redirect_uris:
		problem = check_redirect_uri(uri, loopback)
		if problem:
			raise ValueError(problem)


def validate_known(entries):
	"""Raise ValueError when the pinned list is malformed (checked by the tests on every change of the list)."""
	names, ids = set(), set()
	for entry in entries:
		if set(entry) != {"name", "client_id", "redirect_uris", "loopback"}:
			raise ValueError(f"unexpected keys in {entry.get('name')!r}")
		client_id = entry["client_id"]
		parts = urlsplit(client_id) if isinstance(client_id, str) else None
		if (
			not parts
			or parts.scheme != "https"
			or not parts.hostname
			or parts.fragment
			or len(client_id) > MAX_CLIENT_ID
		):
			raise ValueError(f"client_id must be an https URL without a fragment: {client_id!r}")
		if entry["name"].casefold() in names or client_id in ids:
			raise ValueError(f"duplicate entry {entry['name']!r}")
		names.add(entry["name"].casefold())
		ids.add(client_id)
		if not entry["redirect_uris"]:
			raise ValueError(f"{entry['name']!r} has no redirect URI")
		for uri in entry["redirect_uris"]:
			problem = check_redirect_uri(uri, entry["loopback"])
			if problem:
				raise ValueError(f"{entry['name']!r}: {problem}")


def find_client(client_id, store):
	"""The client for a `client_id` the assistant sent, or None. Never raises on odd input."""
	if not isinstance(client_id, str) or not client_id or len(client_id) > MAX_CLIENT_ID:
		return None
	for entry in known_assistants.KNOWN_ASSISTANTS:
		if entry["client_id"] == client_id:
			return Client(
				entry["client_id"],
				entry["name"],
				tuple(entry["redirect_uris"]),
				bool(entry["loopback"]),
				True,
			)
	if not client_id.startswith(CLIENT_ID_PREFIX):
		return None
	row = store.get_admin_client(client_id)
	if not row:
		return None
	return Client(
		row["client_id"],
		row["name"],
		tuple(row["redirect_uris"]),
		bool(row["loopback"]),
		False,
		row.get("added_by", ""),
	)


def _loopback_match(registered, requested):
	reg, req = _parts(registered), _parts(requested)
	if not reg or not req or reg.scheme != "http" or req.scheme != "http":
		return False
	if reg.hostname not in LOOPBACK_HOSTS or req.hostname != reg.hostname or req.fragment or "#" in requested:
		return False
	return reg.path == req.path and reg.query == req.query


def redirect_allowed(client, redirect_uri):
	"""Exact string match; a client marked loopback also matches a loopback URI that differs only in the port."""
	if not isinstance(redirect_uri, str) or len(redirect_uri) > MAX_URI:
		return False
	if redirect_uri in client.redirect_uris:
		return True
	return client.loopback and any(_loopback_match(reg, redirect_uri) for reg in client.redirect_uris)


def origins(store):
	"""The https origins of every registered redirect URI: the browser origins allowed by CORS."""
	uris = [uri for entry in known_assistants.KNOWN_ASSISTANTS for uri in entry["redirect_uris"]]
	uris += store.admin_redirect_uris()
	found = set()
	for uri in uris:
		parts = _parts(uri)
		if parts and parts.scheme == "https":
			found.add(f"https://{parts.netloc.lower()}")
	return found
