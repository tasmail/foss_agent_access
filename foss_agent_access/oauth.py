"""The authorization server: authorize, consent, token, revoke and the check of an access token.

All of it takes the request as plain dicts (`name -> list of values`) and a `store`, and returns a `Reply`, so it runs
without Frappe. Rules that every function keeps:

- a parameter given twice, or an absurdly long one, is `invalid_request`; nothing here raises on odd input;
- while the module is off (or the site is not on https) every route answers 403 with the reason;
- an error before the redirect URI is trusted is a plain 400 (never a redirect to an unchecked address); after that every
  error redirects with `state` and `iss` (RFC 9207);
- a failed redemption of a code burns it, and any use of a refresh token that is not the current one revokes the grant;
  there is no grace window for a retried refresh (a client that lost the response must connect again);
- a token response and every error are `no-store`.
"""

import time
from dataclasses import dataclass
from urllib.parse import urlencode

from foss_agent_access import config, limits, tokens
from foss_agent_access.clients import Client, find_client, redirect_allowed
from foss_agent_access.metadata import active_address, off_reply, resource_url
from foss_agent_access.reply import NO_STORE, Reply, add_query, forbidden, json_reply, redirect

MAX_PARAM = 4096
MAX_STATE = 1024
MAX_REQUEST_ID = 128


@dataclass(frozen=True)
class NeedLogin:
	"""The user has no session: send them to the login page and back."""


@dataclass(frozen=True)
class Consent:
	"""A valid authorization request that waits for the user's decision on the consent page."""

	request_id: str
	client: Client
	redirect_uri: str
	scopes: tuple
	user: str


def too_many(wait, page=False):
	"""A 429 with the real number of seconds to wait; for a person in a browser (the authorize route) a small page."""
	if page:
		body = f"<!doctype html><title>Too many requests</title><p>Too many requests. Try again in {int(wait)} seconds.</p>"
		reply = Reply(429, body, {**NO_STORE}, "text/html")
	else:
		reply = error("temporarily_unavailable", f"Too many requests; try again in {int(wait)} seconds", 429)
	reply.headers["Retry-After"] = str(int(wait))
	return reply


def error(code, description, status=400):
	return json_reply({"error": code, "error_description": description}, status, no_store=True)


def _flatten(params):
	"""`name -> value` when every parameter is a short string given once, else None."""
	if not isinstance(params, dict):
		return None
	flat = {}
	for name, values in params.items():
		if not isinstance(values, (list, tuple)) or len(values) != 1:
			return None
		if not isinstance(values[0], str) or len(values[0]) > MAX_PARAM:
			return None
		flat[name] = values[0]
	return flat


def _redirect_error(base, redirect_uri, state, code, description, status=302):
	query = {"error": code, "error_description": description}
	if state is not None:
		query["state"] = state
	query["iss"] = base
	return redirect(add_query(redirect_uri, query), status)


def consent_allowed(authorization_header, csrf_token):
	"""Whether the consent POST may proceed: a browser session that holds a CSRF token and no `Authorization` header.

	Frappe skips its own CSRF check when the session holds no token, and a bearer or API-key request has no session token,
	so both are refused here."""
	return not authorization_header and bool(csrf_token)


def retire(existing, old_hash):
	"""Add a used refresh hash to the grant's remembered list, keeping the last `RETIRED_KEEP` (newline separated)."""
	entries = [entry for entry in (existing or "").split("\n") if entry] + [old_hash]
	return "".join(entry + "\n" for entry in entries[-config.RETIRED_KEEP :])


# --- authorize and consent ---------------------------------------------------------------------------------------


def begin_authorization(params, user, store, now=None, ip=""):
	"""Validate an authorization request. Returns a `Reply` (an error or a redirect), `NeedLogin` or `Consent`."""
	now = time.time() if now is None else now
	settings = store.get_settings()
	base = active_address(settings)
	if base is None:
		return off_reply(settings)
	flat = _flatten(params)
	if flat is None or len(flat.get("state", "")) > MAX_STATE:
		return error("invalid_request", "A parameter is repeated, not text, or too long")
	client = find_client(flat.get("client_id"), store)
	if client is None:
		return error("invalid_request", "The client_id is missing or unknown")
	redirect_uri = flat.get("redirect_uri")
	if redirect_uri is None or not redirect_allowed(client, redirect_uri):
		return error("invalid_request", "The redirect_uri is missing or not registered for this client")
	wait = limits.guest_wait(store, "authorize", now, ip)
	if wait:
		return too_many(wait, page=True)
	state = flat.get("state")

	def refuse(code, description):
		return _redirect_error(base, redirect_uri, state, code, description)

	if flat.get("response_type") != "code":
		return refuse("unsupported_response_type", "Only the code response type is supported")
	if flat.get("code_challenge_method") != "S256" or not tokens.valid_pkce_value(flat.get("code_challenge")):
		return refuse(
			"invalid_request", "PKCE with S256 and a 43 to 128 character code_challenge is required"
		)
	if flat.get("resource") != resource_url(base):
		return refuse("invalid_target", "The resource must be the MCP URL of this server")
	scopes = flat.get("scope", config.DEFAULT_SCOPE).split(" ")
	if not scopes or not set(scopes) <= set(config.SCOPES) or len(set(scopes)) != len(scopes):
		return refuse("invalid_scope", "Unknown or repeated scope")
	if user not in (None, "", "Guest") and not store.user_allowed(user):
		return refuse("access_denied", "Your account is not allowed to connect an assistant")
	if "none" in flat.get("prompt", "").split(" "):
		return refuse(
			"login_required" if user in (None, "", "Guest") else "consent_required", "Consent is always asked"
		)
	if user in (None, "", "Guest"):
		return NeedLogin()
	request_id = tokens.new_id()
	store.put_pending(
		request_id,
		{
			"user": user,
			"client_id": client.client_id,
			"redirect_uri": redirect_uri,
			"state": state,
			"code_challenge": flat["code_challenge"],
			"resource": flat["resource"],
			"scope": " ".join(scopes),
		},
		config.CONSENT_TTL,
	)
	return Consent(request_id, client, redirect_uri, tuple(scopes), user)


def decide(form, user, store, now=None):
	"""Handle the consent POST: a code for "approve", `access_denied` for "deny". Only for a session user."""
	now = time.time() if now is None else now
	settings = store.get_settings()
	base = active_address(settings)
	if base is None:
		return off_reply(settings)
	if user in (None, "", "Guest"):
		return forbidden()
	flat = _flatten(form)
	if flat is None or flat.get("decision") not in ("approve", "deny"):
		return error("invalid_request", "Malformed consent request")
	request_id = flat.get("request_id", "")
	pending = store.pop_pending(request_id) if 0 < len(request_id) <= MAX_REQUEST_ID else None
	if not pending or pending.get("user") != user:
		return error(
			"invalid_request",
			"The authorization request expired or is not yours. Start again in the assistant",
		)
	client = find_client(pending["client_id"], store)
	if client is None or not redirect_allowed(client, pending["redirect_uri"]):
		return error("invalid_request", "The client is no longer registered")
	redirect_uri, state = pending["redirect_uri"], pending["state"]
	if flat["decision"] == "approve" and not store.user_allowed(user):
		return _redirect_error(
			base,
			redirect_uri,
			state,
			"access_denied",
			"Your account is not allowed to connect an assistant",
			303,
		)
	if flat["decision"] == "deny":
		return _redirect_error(base, redirect_uri, state, "access_denied", "The user denied the request", 303)
	ident = tokens.new_id()
	code, code_hash = tokens.mint(tokens.CODE, ident)
	store.put_code(
		ident,
		{
			"code_hash": code_hash,
			"user": user,
			"client_id": client.client_id,
			"redirect_uri": redirect_uri,
			"code_challenge": pending["code_challenge"],
			"resource": pending["resource"],
			"scope": pending["scope"],
			"expires": now + config.CODE_TTL,
		},
		now,
	)
	query = {"code": code}
	if state is not None:
		query["state"] = state
	query["iss"] = base
	return redirect(add_query(redirect_uri, query))


# --- token ----------------------------------------------------------------------------------------------------------


def _token_reply(access, refresh, scope):
	return json_reply(
		{
			"access_token": access,
			"token_type": "Bearer",
			"expires_in": config.ACCESS_TTL,
			"refresh_token": refresh,
			"scope": scope,
		},
		no_store=True,
	)


def token(form, store, now=None, ip=""):
	"""The token endpoint: `authorization_code` and `refresh_token`, public clients only (no client secret exists)."""
	now = time.time() if now is None else now
	settings = store.get_settings()
	base = active_address(settings)
	if base is None:
		return off_reply(settings)
	flat = _flatten(form)
	if flat is None:
		return error("invalid_request", "A parameter is repeated, not text, or too long")
	grant_type = flat.get("grant_type")
	if grant_type is None:
		return error("invalid_request", "grant_type is required")
	if grant_type not in ("authorization_code", "refresh_token"):
		return error("unsupported_grant_type", "Only authorization_code and refresh_token are supported")
	client = find_client(flat.get("client_id"), store)
	if client is None:
		return error("invalid_request", "The client_id is missing or unknown")
	refresh_shaped = grant_type == "refresh_token" and tokens.parse(flat.get("refresh_token"), tokens.REFRESH)
	wait = limits.guest_wait(store, "refresh" if refresh_shaped else "token", now, ip)
	if wait:
		return too_many(wait)
	if grant_type == "authorization_code":
		return _redeem_code(flat, client, base, store, now)
	return _refresh(flat, client, base, store, now)


def _redeem_code(flat, client, base, store, now):
	invalid = error("invalid_grant", "The code is invalid, expired or already used")
	code = flat.get("code")
	ident = tokens.parse(code, tokens.CODE)
	row = store.get_code(ident) if ident else None
	if not row or not tokens.equal(tokens.digest(code), row["code_hash"]):
		return invalid
	if row["used"] or not store.claim_code(ident):
		# A second redemption: whatever was minted from the code is revoked.
		minted = (store.get_code(ident, for_update=True) or {}).get("grant_name")
		if minted:
			store.revoke_grant(minted)
		return invalid
	# The code is burnt from here on, whatever the outcome.
	verifier = flat.get("code_verifier")
	if (
		now > row["expires"]
		or row["client_id"] != client.client_id
		or flat.get("redirect_uri") != row["redirect_uri"]
		or not redirect_allowed(client, row["redirect_uri"])
		or not tokens.valid_pkce_value(verifier)
		or not tokens.equal(tokens.s256(verifier), row["code_challenge"])
		or not store.user_allowed(row["user"])
	):
		return invalid
	if flat.get("resource", row["resource"]) != row["resource"] or row["resource"] != resource_url(base):
		return error("invalid_target", "The resource does not match the authorization")
	grant_name = tokens.new_id()
	access, access_hash = tokens.mint(tokens.ACCESS, grant_name)
	refresh, refresh_hash = tokens.mint(tokens.REFRESH, grant_name)
	store.create_grant(
		grant_name,
		{
			"user": row["user"],
			"client_id": client.client_id,
			"scope": row["scope"],
			"resource": row["resource"],
			"access_token_hash": access_hash,
			"access_expires": now + config.ACCESS_TTL,
			"refresh_token_hash": refresh_hash,
			"refresh_expires": now + config.REFRESH_TTL,
			"last_used": now,
		},
	)
	store.set_code_grant(ident, grant_name)
	return _token_reply(access, refresh, row["scope"])


def _is_retired(grant, presented):
	return any(
		tokens.equal(presented, old) for old in (grant["retired_refresh_hashes"] or "").split("\n") if old
	)


def _refresh(flat, client, base, store, now):
	invalid = error("invalid_grant", "The refresh token is invalid, expired or already used")
	presented_token = flat.get("refresh_token")
	ident = tokens.parse(presented_token, tokens.REFRESH)
	grant = store.get_grant(ident) if ident else None
	if not grant or grant["revoked"]:
		return invalid
	presented = tokens.digest(presented_token)
	if _is_retired(grant, presented):
		# A refresh token that was already used: someone else holds a copy. End the grant.
		store.revoke_grant(ident)
		return invalid
	if not tokens.equal(presented, grant["refresh_token_hash"]) or grant["client_id"] != client.client_id:
		return invalid
	if (
		now > grant["refresh_expires"]
		or now - grant["last_used"] > config.REFRESH_IDLE
		or not store.user_allowed(grant["user"])
	):
		store.revoke_grant(ident)
		return invalid
	if flat.get("resource", grant["resource"]) != grant["resource"] or grant["resource"] != resource_url(
		base
	):
		return error("invalid_target", "The resource does not match the grant")
	access, access_hash = tokens.mint(tokens.ACCESS, ident)
	refresh, refresh_hash = tokens.mint(tokens.REFRESH, ident)
	if not store.rotate_refresh(ident, presented, access_hash, now + config.ACCESS_TTL, refresh_hash, now):
		# Lost a race against another use of the same token: that is a reuse, there is no grace window.
		store.revoke_grant(ident)
		return invalid
	return _token_reply(access, refresh, grant["scope"])


# --- revoke and the check of an access token -------------------------------------------------------------------


def revoke(form, store, ip=""):
	"""RFC 7009: whoever holds a token of a grant can end it; the answer is 200 whatever the token was."""
	settings = store.get_settings()
	if active_address(settings) is None:
		return off_reply(settings)
	flat = _flatten(form)
	presented = (flat or {}).get("token")
	if (tokens.parse(presented, tokens.ACCESS) or tokens.parse(presented, tokens.REFRESH)) and (
		wait := limits.guest_wait(store, "revoke", time.time(), ip)
	):
		return too_many(wait)
	for kind, hash_field in ((tokens.ACCESS, "access_token_hash"), (tokens.REFRESH, "refresh_token_hash")):
		ident = tokens.parse(presented, kind)
		grant = store.get_grant(ident) if ident else None
		if grant and (
			tokens.equal(tokens.digest(presented), grant[hash_field])
			or (kind == tokens.REFRESH and _is_retired(grant, tokens.digest(presented)))
		):
			store.revoke_grant(ident)
	return json_reply({}, no_store=True)


def friendly_consent_reply(reply, form):
	"""A browser POST that fails (expired, repeated, switched off) goes back to the consent page, which says so in words;
	an approval or denial (a redirect) is passed on untouched."""
	if reply.status not in (400, 403):
		return reply
	flat = _flatten(form) or {}
	request_id = flat.get("request_id", "")
	if not 0 < len(request_id) <= MAX_REQUEST_ID:
		return redirect(config.CONSENT_PAGE)
	return redirect(f"{config.CONSENT_PAGE}?{urlencode({'request_id': request_id})}")


def disconnect(form, user, store):
	"""A user ends one of their own grants (the "Connected assistants" page). A foreign or unknown grant does nothing."""
	flat = _flatten(form)
	grant = store.get_grant(flat.get("grant", "")) if flat else None
	if grant and grant["user"] == user:
		store.revoke_grant(flat["grant"])
	return redirect(config.CONNECTIONS_PAGE)


def authenticate(presented, store, base, now=None):
	"""The grant an access token belongs to, or None. None for anything that is not fully valid (fail closed)."""
	now = time.time() if now is None else now
	ident = tokens.parse(presented, tokens.ACCESS)
	grant = store.get_grant(ident) if ident else None
	if (
		not grant
		or grant["revoked"]
		or not tokens.equal(tokens.digest(presented), grant["access_token_hash"])
		or now > grant["access_expires"]
		or grant["resource"] != resource_url(base)
		or find_client(grant["client_id"], store) is None
		or not store.user_allowed(grant["user"])
	):
		return None
	return grant
