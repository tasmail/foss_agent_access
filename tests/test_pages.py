import csv
import re
from pathlib import Path

from foss_agent_access import clients, config, oauth, pages
from tests.flow import (
	BASE,
	CLIENT_ID,
	NOW,
	USER,
	authorize_params,
	connect,
	make_store,
	new_pkce,
	q,
	q_all,
)

PACKAGE = Path(__file__).resolve().parent.parent / "foss_agent_access"
WWW = PACKAGE / "www"


def identity(text):
	return text


def uk(text):
	return "UK:" + text


def start(store=None, user=USER, **overrides):
	store = store or make_store()
	_, challenge = new_pkce()
	consent = oauth.begin_authorization(q_all(authorize_params(challenge, **overrides)), user, store, NOW)
	assert isinstance(consent, oauth.Consent)
	return consent, store


def test_the_consent_page_shows_the_facts_of_a_pending_request():
	consent, store = start(scope="agent.read agent.draft")
	data = pages.consent_data(consent.request_id, USER, store, identity)
	assert (
		data["error"] is None
		and data["request_id"] == consent.request_id
		and data["action"] == config.CONSENT_PATH
	)
	assert (
		data["assistant"] == "Test Assistant"
		and data["user"] == USER
		and data["returns_to"] == "assistant.example"
	)
	assert data["origin"] == "added by admin@example.com" and data["local_warning"] == ""
	assert data["permissions"] == [
		"read the data you may see",
		"prepare drafts of documents (it never posts, cancels or deletes)",
	]
	assert (
		data["approve"] == "Approve" and data["deny"] == "Deny" and "more rights than you" in data["notice"]
	)


def test_the_consent_page_is_translated():
	consent, store = start()
	data = pages.consent_data(consent.request_id, USER, store, uk)
	assert data["title"] == "UK:Connect an AI assistant" and data["permissions"] == [
		"UK:read the data you may see"
	]
	assert data["origin"] == "UK:added by admin@example.com"


def test_a_known_assistant_and_a_local_callback_are_labelled(monkeypatch):
	entry = {
		"name": "Known One",
		"client_id": "https://known.example/c.json",
		"redirect_uris": ["http://127.0.0.1/cb"],
		"loopback": True,
	}
	monkeypatch.setattr(clients.known_assistants, "KNOWN_ASSISTANTS", [entry])
	consent, store = start(client_id=entry["client_id"], redirect_uri="http://127.0.0.1:5000/cb")
	data = pages.consent_data(consent.request_id, USER, store, identity)
	assert (
		data["origin"] == "known assistant"
		and data["assistant"] == "Known One"
		and "your own computer" in data["local_warning"]
	)
	assert data["returns_to"] == "127.0.0.1:5000"
	store.add_admin_client("aac_noadder", "No Adder", ["https://x.example/cb"], added_by="")
	consent, store = start(store, client_id="aac_noadder", redirect_uri="https://x.example/cb")
	assert (
		pages.consent_data(consent.request_id, USER, store, identity)["origin"] == "added by an administrator"
	)


def test_the_consent_page_shows_nothing_to_anyone_else_or_for_a_gone_request():
	consent, store = start()
	for request_id, user in (
		(consent.request_id, "mallory@example.com"),
		(consent.request_id, "Guest"),
		("nope", USER),
		("", USER),
		(None, USER),
		(5, USER),
		("x" * 129, USER),
	):
		data = pages.consent_data(request_id, user, store, identity)
		assert data["error"] and "assistant" not in data and "request_id" not in data
	del store.admin_clients[CLIENT_ID]
	assert pages.consent_data(consent.request_id, USER, store, identity)["error"]
	assert consent.request_id in store.pending  # looking does not spend the request


def test_connections_list_only_the_users_live_grants():
	store = make_store()
	mine = connect(store)
	other_store_user = make_store()
	connect(other_store_user)
	data = pages.connections_data(USER, store, identity)
	assert len(data["rows"]) == 1 and data["action"] == config.DISCONNECT_PATH
	row = data["rows"][0]
	assert row["assistant"] == "Test Assistant" and row["permissions"] == ["read the data you may see"]
	assert row["connected"] == row["refreshed"] == "2027-01-15 08:00 UTC" and row["grant"].isalnum()
	assert pages.connections_data("bob@example.com", store, identity)["rows"] == []
	oauth.revoke(q_all({"token": mine["access_token"]}), store)
	assert pages.connections_data(USER, store, identity)["rows"] == []


def test_a_grant_of_a_removed_client_is_still_listed_so_that_it_can_be_disconnected():
	store = make_store()
	connect(store)
	del store.admin_clients[CLIENT_ID]
	row = pages.connections_data(USER, store, identity)["rows"][0]
	assert row["assistant"] == "An assistant that is no longer registered"


def test_a_user_disconnects_only_their_own_live_grants():
	store = make_store()
	data = connect(store)
	name = pages.connections_data(USER, store, identity)["rows"][0]["grant"]
	for form, user in (
		(q(grant=name), "mallory@example.com"),
		(q(grant=name), "Guest"),
		(q(grant="nope"), USER),
		(None, USER),
		({"grant": [name, name]}, USER),
	):
		reply = oauth.disconnect(form, user, store)
		assert reply.status == 303 and reply.headers["Location"] == config.CONNECTIONS_PAGE
		assert oauth.authenticate(data["access_token"], store, BASE, NOW), (form, user)
	reply = oauth.disconnect(q(grant=name), USER, store)
	assert reply.status == 303 and reply.headers["Cache-Control"] == "no-store"
	assert oauth.authenticate(data["access_token"], store, BASE, NOW) is None
	assert oauth.disconnect(q(grant=name), USER, store).status == 303  # repeating is harmless


class Response:
	def __init__(self):
		self.headers = {}


class Request:
	def __init__(self, path):
		self.path = path


def test_the_pages_are_never_framed_cached_or_leaked_by_referrer():
	for path in (config.CONSENT_PAGE, config.CONNECTIONS_PAGE):
		response = Response()
		pages.add_headers(response, Request(path))
		assert (
			response.headers["X-Frame-Options"] == "DENY"
			and "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
		)
		assert (
			response.headers["Cache-Control"] == "no-store"
			and response.headers["Referrer-Policy"] == "no-referrer"
		)
	other = Response()
	pages.add_headers(other, Request("/app"))
	pages.add_headers(None, Request(config.CONSENT_PAGE))
	assert other.headers == {}


def test_every_value_a_template_prints_is_escaped_and_the_forms_carry_a_csrf_token():
	for name in ("assistant-consent.html", "assistant-connections.html"):
		source = (WWW / name).read_text()
		for expression in re.findall(r"{{(.*?)}}", source):
			assert re.search(r"\|\s*e\s*$", expression.strip()), (name, expression)
		assert "|safe" not in source.replace(" ", "") and "{% autoescape false" not in source
		assert 'method="post"' in source and 'name="csrf_token"' in source
		assert "frappe.csrf_token" not in source and "<script" not in source


def test_the_consent_form_posts_the_decision_to_the_consent_route_only():
	source = (WWW / "assistant-consent.html").read_text()
	assert 'name="decision" value="approve"' in source and 'name="decision" value="deny"' in source
	assert 'name="request_id"' in source


def test_the_page_controllers_send_a_guest_to_log_in_before_anything_else():
	for name in ("assistant_consent.py", "assistant_connections.py"):
		source = (WWW / name).read_text()
		assert source.index('frappe.session.user == "Guest"') < source.index("FrappeStore()")
		assert (
			"/login?redirect-to=" in source and "raise frappe.Redirect" in source and "no_cache = 1" in source
		)


def test_every_text_passed_to_translate_has_a_ukrainian_translation():
	source = (PACKAGE / "pages.py").read_text()
	literals = set(re.findall(r'translate\(\s*"((?:[^"\\]|\\.)*)"', source))
	assert len(literals) >= 20
	with open(PACKAGE / "translations" / "uk.csv", encoding="utf-8", newline="") as handle:
		rows = list(csv.reader(handle))
	assert all(len(row) == 2 and row[0] and row[1] for row in rows)
	translated = dict(rows)
	assert literals <= set(translated), literals - set(translated)
	assert set(translated) <= literals, set(translated) - literals
	for source_text, text in translated.items():
		assert text != source_text
		assert source_text.count("{0}") == text.count("{0}")
	assert "ШІ-помічник" in translated["Assistant"]


def test_the_connections_page_data_is_translated():
	store = make_store()
	connect(store)
	data = pages.connections_data(USER, store, uk)
	assert data["title"] == "UK:Connected assistants" and data["disconnect"] == "UK:Disconnect"
	assert data["rows"][0]["permissions"] == ["UK:read the data you may see"]


def test_an_oversized_request_id_never_reaches_the_cache():
	store = make_store()
	looked = []
	store.peek_pending = lambda request_id: looked.append(request_id)
	pages.consent_data("x" * 129, USER, store, identity)
	pages.consent_data(7, USER, store, identity)
	assert looked == []


def test_every_page_template_has_the_controller_frappe_will_load():
	"""Frappe turns `-` into `_` when it looks for the controller of `www/some-page.html`; any other name is dead code."""
	templates = sorted(WWW.glob("*.html"))
	assert [t.name for t in templates] == ["assistant-connections.html", "assistant-consent.html"]
	for template in templates:
		controller = WWW / (template.stem.replace("-", "_") + ".py")
		assert controller.is_file(), controller
		assert "def get_context(context)" in controller.read_text()
	assert not [p.name for p in WWW.glob("*-*.py")], "a controller with a hyphen is never loaded"


def test_the_headers_are_set_whatever_way_frappe_is_asked_for_the_page():
	for path in (
		"/assistant-consent",
		"/assistant-consent/",
		"/assistant-consent.html",
		"/assistant-consent.html/",
		"/assistant-connections",
		"/assistant-connections/",
		"/assistant-connections.html",
	):
		response = Response()
		pages.add_headers(response, Request(path))
		assert response.headers["X-Frame-Options"] == "DENY", path
		assert response.headers["Content-Security-Policy"] == "frame-ancestors 'none'", path
		assert "form-action" not in response.headers["Content-Security-Policy"]
		assert response.headers["Cache-Control"] == "no-store" and response.headers["Pragma"] == "no-cache"
		assert response.headers["Referrer-Policy"] == "no-referrer"
	for path in (
		"/assistant-consent-x",
		"/assistant-consent/x",
		"/xassistant-consent",
		"/assistant",
		"",
		None,
		"/assistant-consent.htm",
	):
		response = Response()
		pages.add_headers(response, Request(path))
		assert response.headers == {}, path


def test_a_draft_permission_shows_reading_too_in_both_pages():
	consent, store = start(scope="agent.draft")
	assert pages.consent_data(consent.request_id, USER, store, identity)["permissions"] == [
		"read the data you may see",
		"prepare drafts of documents (it never posts, cancels or deletes)",
	]
	words = pages.scope_words(identity)
	assert pages.permission_lines("agent.read", words) == ["read the data you may see"]
	assert len(pages.permission_lines("agent.read agent.draft", words)) == 2
	assert pages.permission_lines("agent.draft agent.read", words) == pages.permission_lines(
		"agent.draft", words
	)
	assert pages.permission_lines("", words) == [] and pages.permission_lines(None, words) == []
	assert pages.permission_lines("other", words) == []
	store = make_store()
	code_data = connect(store)
	next(iter(store.grants.values()))["scope"] = "agent.draft"
	assert len(pages.connections_data(USER, store, identity)["rows"][0]["permissions"]) == 2
	assert code_data


def test_the_origin_shows_the_full_name_of_the_administrator():
	consent, store = start()
	store.full_names["admin@example.com"] = "Anna Admin"
	assert pages.consent_data(consent.request_id, USER, store, identity)["origin"] == "added by Anna Admin"


def test_a_grant_that_can_no_longer_be_refreshed_is_not_listed():
	store = make_store()
	connect(store)
	grant = next(iter(store.grants.values()))
	assert len(pages.connections_data(USER, store, identity, now=NOW + 60)["rows"]) == 1
	assert pages.connections_data(USER, store, identity, now=NOW + 7 * 86400 + 1)["rows"] == []  # idle
	grant["last_used"] = NOW + 29 * 86400
	assert len(pages.connections_data(USER, store, identity, now=NOW + 30 * 86400 - 1)["rows"]) == 1
	assert (
		pages.connections_data(USER, store, identity, now=NOW + 30 * 86400 + 1)["rows"] == []
	)  # past 30 days


def test_the_time_format_is_a_parameter_of_the_page_data():
	store = make_store()
	connect(store)
	row = pages.connections_data(USER, store, identity, now=NOW + 1, when=lambda epoch: f"<{int(epoch)}>")[
		"rows"
	][0]
	assert row["connected"] == f"<{int(NOW)}>" and row["refreshed"] == f"<{int(NOW)}>"


def test_the_buttons_are_big_stacked_on_small_screens_and_show_focus():
	for name in ("assistant-consent.html", "assistant-connections.html"):
		source = (WWW / name).read_text()
		assert "min-height: 44px" in source and ":focus-visible" in source and "btn-sm" not in source
	assert "flex-wrap: wrap" in (WWW / "assistant-consent.html").read_text()


def test_the_portal_menu_and_the_settings_form_link_to_the_connections_page():
	from foss_agent_access import hooks

	assert hooks.portal_menu_items == [
		{"title": "Connected assistants", "route": config.CONNECTIONS_PAGE, "role": ""}
	]
	script = (
		PACKAGE / "agent_access" / "doctype" / "agent_access_settings" / "agent_access_settings.js"
	).read_text()
	assert config.CONNECTIONS_PAGE in script and "add_custom_button" in script


def test_a_failed_consent_post_goes_back_to_the_page_that_explains_it():
	consent, store = start()
	form = q(request_id=consent.request_id, decision="approve")
	assert oauth.decide(form, USER, store, NOW).status == 303
	again = oauth.decide(form, USER, store, NOW)
	assert again.status == 400
	back = oauth.friendly_consent_reply(again, form)
	assert (
		back.status == 303
		and back.headers["Location"] == f"{config.CONSENT_PAGE}?request_id={consent.request_id}"
	)
	assert back.headers["Cache-Control"] == "no-store"
	forbidden = oauth.decide(form, "Guest", store, NOW)
	assert forbidden.status == 403
	assert oauth.friendly_consent_reply(forbidden, form).headers["Location"].startswith(config.CONSENT_PAGE)
	for odd in (None, {}, q(request_id=""), q(request_id="x" * 129), {"request_id": ["a", "b"]}):
		assert oauth.friendly_consent_reply(again, odd).headers["Location"] == config.CONSENT_PAGE
	weird = q(request_id="a b&c=d")
	assert (
		oauth.friendly_consent_reply(again, weird).headers["Location"]
		== f"{config.CONSENT_PAGE}?request_id=a+b%26c%3Dd"
	)


def test_an_approval_or_a_denial_is_passed_on_untouched():
	consent, store = start()
	form = q(request_id=consent.request_id, decision="deny")
	reply = oauth.decide(form, USER, store, NOW)
	assert oauth.friendly_consent_reply(reply, form) is reply
	consent, store = start()
	form = q(request_id=consent.request_id, decision="approve")
	reply = oauth.decide(form, USER, store, NOW)
	assert oauth.friendly_consent_reply(reply, form) is reply


def test_the_consent_page_says_in_words_what_the_redirect_back_means():
	consent, store = start()
	oauth.decide(q(request_id=consent.request_id, decision="approve"), USER, store, NOW)
	data = pages.consent_data(consent.request_id, USER, store, identity)
	assert data["error"] == "This request has expired or is not yours. Start again in your assistant."
