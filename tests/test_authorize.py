import pytest

from foss_agent_access import oauth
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
	q_all,
	query_of,
)

_, CHALLENGE = new_pkce()


def begin(store=None, user=USER, **overrides):
	store = store or make_store()
	return oauth.begin_authorization(q_all(authorize_params(CHALLENGE, **overrides)), user, store, NOW), store


def assert_page_error(reply, code="invalid_request"):
	"""An error shown to the user, never a redirect (the redirect address is not trusted yet)."""
	assert reply.status == 400 and "Location" not in reply.headers
	assert body(reply)["error"] == code
	assert reply.headers["Cache-Control"] == "no-store" and reply.headers["Pragma"] == "no-cache"


def assert_redirect_error(reply, code, state="st-1"):
	assert reply.status == 302
	query = query_of(reply)
	assert query["error"] == code and query["iss"] == "https://erp.example.com"
	if state is not None:
		assert query["state"] == state
	assert reply.headers["Location"].startswith(REDIRECT + "?")


def test_a_valid_request_waits_for_consent_and_is_remembered_for_the_user():
	consent, store = begin()
	assert isinstance(consent, oauth.Consent)
	assert (
		consent.client.name == "Test Assistant" and consent.user == USER and consent.scopes == ("agent.read",)
	)
	pending = store.pending[consent.request_id]
	assert pending == {
		"user": USER,
		"client_id": CLIENT_ID,
		"redirect_uri": REDIRECT,
		"state": "st-1",
		"code_challenge": CHALLENGE,
		"resource": RESOURCE,
		"scope": "agent.read",
	}
	assert len(consent.request_id) == 32


def test_consent_is_asked_every_time_whatever_the_user_did_before():
	store = make_store()
	first, _ = begin(store)
	second, _ = begin(store, prompt="consent", skip_authorization="1")
	assert isinstance(first, oauth.Consent) and isinstance(second, oauth.Consent)
	assert first.request_id != second.request_id


def test_a_guest_is_sent_to_log_in_only_after_the_request_is_valid():
	reply, _ = begin(user="Guest")
	assert isinstance(reply, oauth.NeedLogin)
	reply, _ = begin(user="Guest", code_challenge_method="plain")
	assert_redirect_error(reply, "invalid_request")
	assert isinstance(begin(user=None)[0], oauth.NeedLogin)


def test_everything_is_403_while_the_module_is_off():
	for disabled, address in (
		(True, "https://erp.example.com"),
		(False, ""),
		(False, "http://erp.example.com"),
	):
		store = make_store()
		store.settings = type(store.settings)(disabled, address)
		reply, _ = begin(store)
		assert reply.status == 403


@pytest.mark.parametrize(
	"client_id",
	[None, "", "unknown", "aac_missing", "https://evil.example/c.json", "x" * 5000, "aac_" + "x" * 600],
)
def test_a_missing_or_unknown_client_is_a_plain_error(client_id):
	reply, store = begin(client_id=client_id)
	assert_page_error(reply)
	assert not store.pending


@pytest.mark.parametrize(
	"redirect_uri",
	[
		None,
		"",
		"https://assistant.example/callback/",
		"https://assistant.example/callbac",
		"https://assistant.example/callback?x=1",
		"https://evil.example/callback",
		"http://[::1]/cb",
		"http://[::1",
		"http://127.0.0.1:99999/cb",
		"javascript:alert(1)",
		"https://assistant.example/callback#f",
		"x" * 5000,
	],
)
def test_a_missing_malformed_or_unregistered_redirect_uri_is_a_plain_error(redirect_uri):
	reply, store = begin(redirect_uri=redirect_uri)
	assert_page_error(reply)
	assert not store.pending


def test_a_registered_loopback_redirect_on_another_port_is_accepted():
	consent, _ = begin(redirect_uri="http://127.0.0.1:51234/cb")
	assert isinstance(consent, oauth.Consent) and consent.redirect_uri == "http://127.0.0.1:51234/cb"
	reply, _ = begin(redirect_uri="http://localhost:51234/cb")
	assert_page_error(reply)


@pytest.mark.parametrize(
	"response_type",
	[
		"token",
		"id_token",
		"id_token token",
		"code id_token",
		"code token",
		"code token id_token",
		"",
		"CODE",
		None,
	],
)
def test_only_the_code_response_type_is_accepted(response_type):
	reply, store = begin(response_type=response_type)
	assert_redirect_error(reply, "unsupported_response_type")
	assert not store.pending


def test_pkce_is_required_and_only_s256():
	for overrides in (
		{"code_challenge": None},
		{"code_challenge_method": None},
		{"code_challenge_method": "plain"},
		{"code_challenge_method": "s256"},
		{"code_challenge_method": "S512"},
		{"code_challenge": "a" * 42},
		{"code_challenge": "a" * 129},
		{"code_challenge": "a" * 42 + "!"},
		{"code_challenge": "short"},
	):
		reply, store = begin(**overrides)
		assert_redirect_error(reply, "invalid_request")
		assert not store.pending, overrides
	for length in (43, 128):
		assert isinstance(begin(code_challenge="a" * length)[0], oauth.Consent)


@pytest.mark.parametrize(
	"resource",
	[
		None,
		"",
		RESOURCE + "/",
		RESOURCE + "#f",
		RESOURCE + "?x=1",
		"https://other.example.com/api/method/foss_agent_access.mcp.handle",
		"https://erp.example.com",
		"http://erp.example.com/api/method/foss_agent_access.mcp.handle",
		"mcp",
	],
)
def test_the_resource_must_be_this_servers_mcp_url(resource):
	reply, store = begin(resource=resource)
	assert_redirect_error(reply, "invalid_target")
	assert not store.pending


def test_scopes_are_known_and_not_repeated():
	assert begin(scope="agent.read agent.draft")[0].scopes == ("agent.read", "agent.draft")
	assert begin(scope=None)[0].scopes == ("agent.read",)
	for scope in ("", "admin", "agent.read agent.read", "agent.read  agent.draft", "all"):
		assert_redirect_error(begin(scope=scope)[0], "invalid_scope")


def test_a_repeated_or_oversized_parameter_is_a_plain_error():
	store = make_store()
	params = q_all(authorize_params(CHALLENGE))
	params["resource"] = [RESOURCE, RESOURCE]
	assert_page_error(oauth.begin_authorization(params, USER, store, NOW))
	params = q_all(authorize_params(CHALLENGE, state="s" * 1025))
	assert_page_error(oauth.begin_authorization(params, USER, store, NOW))
	params = q_all(authorize_params(CHALLENGE, scope="s" * 5000))
	assert_page_error(oauth.begin_authorization(params, USER, store, NOW))
	for odd in (None, [], "client_id=x", {"client_id": "x"}, {"client_id": [5]}, {"client_id": []}):
		assert_page_error(oauth.begin_authorization(odd, USER, store, NOW))


def test_error_redirects_keep_the_state_and_an_existing_query():
	store = make_store()
	store.add_admin_client("aac_q", "Q", ["https://q.example/cb?tenant=1"])
	params = q_all(
		authorize_params(
			CHALLENGE,
			client_id="aac_q",
			redirect_uri="https://q.example/cb?tenant=1",
			response_type="token",
			state="a b&c",
		)
	)
	reply = oauth.begin_authorization(params, USER, store, NOW)
	assert reply.headers["Location"].startswith(
		"https://q.example/cb?tenant=1&error=unsupported_response_type"
	)
	assert query_of(reply)["state"] == "a b&c"
	params = q_all(authorize_params(CHALLENGE, response_type="token", state=None))
	assert "state" not in query_of(oauth.begin_authorization(params, USER, store, NOW))


def test_prompt_none_never_shows_the_consent_page():
	reply, store = begin(prompt="none")
	assert_redirect_error(reply, "consent_required")
	reply, store = begin(user="Guest", prompt="login none")
	assert_redirect_error(reply, "login_required")
	assert not store.pending
	assert isinstance(begin(prompt="consent")[0], oauth.Consent)
	assert isinstance(begin(prompt="nonexistent")[0], oauth.Consent)


def test_the_stored_name_of_a_client_is_used_after_the_lookup():
	store = make_store()
	# MariaDB matches the id ignoring case, so the lookup answers for a differently written id
	consent = oauth.begin_authorization(
		q_all(authorize_params(CHALLENGE, client_id=CLIENT_ID.replace("test", "TEST"))), USER, store, NOW
	)
	assert isinstance(consent, oauth.Consent) and consent.client.client_id == CLIENT_ID
	assert store.pending[consent.request_id]["client_id"] == CLIENT_ID


def test_a_user_who_may_not_connect_is_refused_before_the_consent_page():
	store = make_store()
	store.disabled_users.add(USER)  # the fake's "not allowed": disabled or without a connect role
	reply, _ = begin(store)
	assert_redirect_error(reply, "access_denied")
	assert not store.pending
	assert isinstance(
		begin(store, user="Guest")[0], oauth.NeedLogin
	)  # a guest is sent to log in first, and checked then
