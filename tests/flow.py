"""A small driver for the whole authorization flow, shared by the OAuth tests."""

import json
import secrets
from urllib.parse import parse_qs, urlsplit

from foss_agent_access import oauth, tokens
from tests.fakes import FakeStore

BASE = "https://erp.example.com"
RESOURCE = BASE + "/api/method/foss_agent_access.mcp.handle"
CLIENT_ID = "aac_testclient"
REDIRECT = "https://assistant.example/callback"
USER = "alice@example.com"
NOW = 1_800_000_000.0


def make_store():
	store = FakeStore()
	store.add_admin_client(CLIENT_ID, "Test Assistant", [REDIRECT, "http://127.0.0.1/cb"], loopback=True)
	return store


def q(**params):
	"""A query or form as the web layer hands it over: every name maps to a list of values."""
	return {name: [value] for name, value in params.items()}


def new_pkce():
	verifier = secrets.token_urlsafe(48)
	return verifier, tokens.s256(verifier)


def authorize_params(challenge, **overrides):
	params = {
		"client_id": CLIENT_ID,
		"redirect_uri": REDIRECT,
		"response_type": "code",
		"code_challenge": challenge,
		"code_challenge_method": "S256",
		"resource": RESOURCE,
		"state": "st-1",
		"scope": "agent.read",
	}
	params.update(overrides)
	return {name: value for name, value in params.items() if value is not None}


def query_of(reply):
	"""The query parameters of a redirect reply (single values)."""
	return {name: values[0] for name, values in parse_qs(urlsplit(reply.headers["Location"]).query).items()}


def body(reply):
	return json.loads(reply.body)


def get_code(store, verifier_challenge=None, now=NOW, user=USER, **overrides):
	"""Authorize and approve; returns (code, verifier, redirect reply)."""
	verifier, challenge = new_pkce()
	consent = oauth.begin_authorization(q_all(authorize_params(challenge, **overrides)), user, store, now)
	assert isinstance(consent, oauth.Consent), consent
	reply = oauth.decide(q(request_id=consent.request_id, decision="approve"), user, store, now)
	assert reply.status == 303, reply
	return query_of(reply)["code"], verifier, reply


def q_all(params):
	return {name: [value] for name, value in params.items()}


def token_form(code, verifier, **overrides):
	form = {
		"grant_type": "authorization_code",
		"code": code,
		"code_verifier": verifier,
		"client_id": CLIENT_ID,
		"redirect_uri": REDIRECT,
	}
	form.update(overrides)
	return q_all({name: value for name, value in form.items() if value is not None})


def connect(store, now=NOW):
	"""A complete connection: returns the token response as a dict."""
	code, verifier, _ = get_code(store, now=now)
	reply = oauth.token(token_form(code, verifier), store, now)
	assert reply.status == 200, reply.body
	return body(reply)


def refresh_form(refresh_token, **overrides):
	form = {"grant_type": "refresh_token", "refresh_token": refresh_token, "client_id": CLIENT_ID}
	form.update(overrides)
	return q_all({name: value for name, value in form.items() if value is not None})
