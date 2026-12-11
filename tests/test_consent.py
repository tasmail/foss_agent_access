from foss_agent_access import clients, consent_page, oauth, tokens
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


def test_the_consent_page_shows_the_facts_and_escapes_everything():
	store = make_store()
	store.add_admin_client(
		"aac_x", '<script>alert("x")</script>', ["https://assistant.example/callback"], added_by="<b>boss</b>"
	)
	consent, _, _ = start(store, client_id="aac_x", user='a"><i>@example.com')
	reply = consent_page.render(consent, 'tok"><x>')
	html = reply.body
	assert reply.status == 200 and reply.content_type == "text/html"
	assert "<script>" not in html and "<b>boss" not in html and "<i>" not in html and '"><x>' not in html
	assert "&lt;script&gt;" in html and "added by an administrator" in html and "assistant.example" in html
	assert 'name="request_id"' in html and consent.request_id in html and 'name="csrf_token"' in html
	assert 'action="/api/method/foss_agent_access.api.consent"' in html and 'method="post"' in html
	assert (
		reply.headers["X-Frame-Options"] == "DENY"
		and "frame-ancestors 'none'" in reply.headers["Content-Security-Policy"]
	)
	assert reply.headers["Cache-Control"] == "no-store" and reply.headers["Referrer-Policy"] == "no-referrer"


def test_the_consent_page_names_a_known_assistant_and_warns_about_a_local_callback(monkeypatch):
	entry = {
		"name": "Known One",
		"client_id": "https://known.example/c.json",
		"redirect_uris": ["http://127.0.0.1/cb"],
		"loopback": True,
	}
	monkeypatch.setattr(clients.known_assistants, "KNOWN_ASSISTANTS", [entry])
	consent, _, _ = start(client_id=entry["client_id"], redirect_uri="http://127.0.0.1:5000/cb")
	html = consent_page.render(consent, "t").body
	assert "Known One" in html and "known assistant" in html and "on your own computer" in html
	assert "agent.draft" not in html and "read the data you may see" in html
	consent, _, _ = start(scope="agent.read agent.draft")
	html = consent_page.render(consent, "t").body
	assert "prepare drafts" in html and "on your own computer" not in html
