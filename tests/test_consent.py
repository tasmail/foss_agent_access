from foss_agent_access import oauth, tokens
from tests.flow import (
	CLIENT_ID,
	NOW,
	REDIRECT,
	RESOURCE,
	USER,
	authorize_params,
	body,
	make_store,
	new_pkce,
	q,
	q_all,
	query_of,
)


def start(store=None, user=USER, **overrides):
	store = store or make_store()
	_, challenge = new_pkce()
	consent = oauth.begin_authorization(q_all(authorize_params(challenge, **overrides)), user, store, NOW)
	assert isinstance(consent, oauth.Consent)
	return consent, store, challenge


def decide(store, request_id, decision="approve", user=USER, now=NOW):
	return oauth.decide(q(request_id=request_id, decision=decision), user, store, now)


def test_approve_redirects_with_a_code_the_state_and_the_issuer():
	consent, store, challenge = start()
	reply = decide(store, consent.request_id)
	assert reply.status == 303 and reply.headers["Location"].startswith(REDIRECT + "?")
	query = query_of(reply)
	assert (
		set(query) == {"code", "state", "iss"}
		and query["state"] == "st-1"
		and query["iss"] == "https://erp.example.com"
	)
	ident = tokens.parse(query["code"], tokens.CODE)
	row = store.codes[ident]
	assert row["code_hash"] == tokens.digest(query["code"]) and query["code"] not in str(store.codes)
	assert row | {"code_hash": None} == {
		"code_hash": None,
		"user": USER,
		"client_id": CLIENT_ID,
		"redirect_uri": REDIRECT,
		"code_challenge": challenge,
		"resource": RESOURCE,
		"scope": "agent.read",
		"expires": NOW + 60,
		"used": False,
		"grant_name": None,
	}
	assert reply.headers["Cache-Control"] == "no-store"


def test_deny_redirects_with_access_denied_the_state_and_the_issuer_and_no_code():
	consent, store, _ = start()
	reply = decide(store, consent.request_id, "deny")
	assert reply.status == 303
	assert query_of(reply) == {
		"error": "access_denied",
		"error_description": "The user denied the request",
		"state": "st-1",
		"iss": "https://erp.example.com",
	}
	assert not store.codes


def test_the_request_can_be_decided_only_once():
	consent, store, _ = start()
	assert decide(store, consent.request_id).status == 303
	again = decide(store, consent.request_id)
	assert again.status == 400 and body(again)["error"] == "invalid_request"
	assert len(store.codes) == 1


def test_another_user_cannot_use_the_request_and_a_guest_cannot_decide():
	consent, store, _ = start()
	assert decide(store, consent.request_id, user="mallory@example.com").status == 400
	assert decide(store, consent.request_id, user="Guest").status == 403
	assert decide(store, consent.request_id, user=None).status == 403
	assert not store.codes


def test_unknown_malformed_or_missing_requests_and_decisions_are_plain_errors():
	consent, store, _ = start()
	for form in (
		q(request_id="nope", decision="approve"),
		q(request_id="", decision="approve"),
		q(request_id="x" * 129, decision="approve"),
		q(decision="approve"),
		q(request_id=consent.request_id),
		q(request_id=consent.request_id, decision="yes"),
		q(request_id=consent.request_id, decision="APPROVE"),
		{"request_id": [consent.request_id, consent.request_id], "decision": ["approve"]},
		None,
		"decision=approve",
	):
		reply = oauth.decide(form, USER, store, NOW)
		assert reply.status == 400 and body(reply)["error"] == "invalid_request", form
	assert not store.codes
	assert consent.request_id in store.pending  # a malformed form does not spend the request


def test_nothing_is_decided_while_off_or_after_the_client_is_gone():
	consent, store, _ = start()
	del store.admin_clients[CLIENT_ID]
	reply = decide(store, consent.request_id)
	assert reply.status == 400 and not store.codes
	consent, store, _ = start()
	store.settings = type(store.settings)(False, "https://erp.example.com")
	assert decide(store, consent.request_id).status == 403


def test_a_redirect_uri_removed_from_the_client_in_the_meantime_is_refused():
	consent, store, _ = start()
	store.admin_clients[CLIENT_ID]["redirect_uris"] = ["https://other.example/cb"]
	assert decide(store, consent.request_id).status == 400 and not store.codes


def test_a_user_who_lost_the_right_to_connect_cannot_approve_but_can_deny():
	consent, store, _ = start()
	store.disabled_users.add(USER)
	reply = decide(store, consent.request_id)
	assert reply.status == 303 and query_of(reply)["error"] == "access_denied" and not store.codes
	consent, store, _ = start()
	store.disabled_users.add(USER)
	assert (
		query_of(decide(store, consent.request_id, "deny"))["error_description"]
		== "The user denied the request"
	)
