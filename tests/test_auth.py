"""Token confinement (plan 6.1, QA check 3), run against a stand-in for the parts of Frappe the hooks touch."""

import sys
import time
import types

import pytest

from foss_agent_access import auth, config
from tests.flow import BASE, NOW, USER, connect, make_store

MCP = config.MCP_PATH
OTHER_ROUTES = [
	"/api/resource/Item",
	"/api/resource/Item/ITEM-1",
	"/api/method/frappe.client.get_list",
	"/api/method/frappe.client.delete",
	"/api/method/frappe.client.get",
	"/api/method/frappe.handler.run_doc_method",
	"/api/v2/document/Item",
	"/api/v2/method/foss_agent_access.mcp.handle",
	"/api/method/frappe.integrations.oauth2.introspect_token",
	"/api/method/frappe.integrations.oauth2.openid_profile",
	"/api/method/frappe.integrations.oauth2.approve",
	"/api/method/foss_agent_access.api.consent",
	"/api/method/foss_agent_access.api.token",
	"/api/method/foss_agent_access.api.authorize",
	"/backups/site.sql.gz",
	"/private/files/secret.pdf",
	"/",
	"/me",
	"/app/item",
	MCP + "/",
	MCP + "/extra",
	MCP + ".",
	"/api/method/foss_agent_access.mcp.handle2",
	"//api/method/foss_agent_access.mcp.handle",
	"/api/method/FOSS_AGENT_ACCESS.MCP.HANDLE",
]


class AuthenticationError(Exception):
	pass


def install(
	monkeypatch, store, path=MCP, header=None, form=None, cookie_user="Guest", override=None, restricted=()
):
	"""A fake `frappe` for one request. `set_user` resets `form_dict` as the real one does."""
	environ = {"HTTP_AUTHORIZATION": header} if header is not None else {}
	frappe = types.ModuleType("frappe")
	frappe.AuthenticationError = AuthenticationError
	frappe.local = types.SimpleNamespace(
		request=types.SimpleNamespace(path=path, environ=environ),
		form_dict=dict(form or {}),
		flags={},
		session=types.SimpleNamespace(user=cookie_user),
	)
	frappe.get_request_header = lambda name, default=None: environ.get(
		"HTTP_" + name.upper().replace("-", "_"), default
	)
	frappe.override_whitelisted_method = lambda method: override or method
	frappe.ip_checks = []

	def validate_ip_address(user):
		frappe.ip_checks.append(user)
		if user in restricted:
			raise AuthenticationError

	frappe.auth = types.SimpleNamespace(validate_ip_address=validate_ip_address)

	def set_user(username):
		frappe.local.session.user = username
		frappe.local.form_dict = {}

	frappe.set_user = set_user
	monkeypatch.setitem(sys.modules, "frappe", frappe)
	store_module = types.ModuleType("foss_agent_access.store")
	store_module.FrappeStore = lambda: store
	monkeypatch.setitem(sys.modules, "foss_agent_access.store", store_module)
	return frappe


def run_hooks(frappe):
	"""What Frappe does: `before_request` hooks, then `validate_auth` (Frappe's own bearer checks never accept our tokens)."""
	auth.strip_bearer()
	auth.authenticate()


@pytest.fixture
def live(monkeypatch):
	"""A store with a connected assistant whose token is valid now."""
	store = make_store()
	monkeypatch.setattr(time, "time", lambda: NOW)
	return store, connect(store)["access_token"]


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER", "bEaReR"])
def test_a_valid_token_on_exactly_the_mcp_path_logs_in_its_user_and_is_taken_out_of_the_request(
	monkeypatch, live, scheme
):
	store, token = live
	frappe = install(
		monkeypatch,
		store,
		header=f"{scheme} {token}",
		form={"jsonrpc": "2.0", "method": "ping"},
		cookie_user="bob@example.com",
	)
	run_hooks(frappe)
	assert frappe.local.session.user == USER
	assert frappe.local.form_dict == {"jsonrpc": "2.0", "method": "ping"}
	assert frappe.local.flags[auth.GRANT_FLAG]["user"] == USER
	assert "HTTP_AUTHORIZATION" not in frappe.local.request.environ
	assert frappe.get_request_header("Authorization", "") == ""


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER"])
@pytest.mark.parametrize("path", OTHER_ROUTES)
@pytest.mark.parametrize("cookie_user", ["Guest", "bob@example.com"])
def test_our_token_is_refused_on_every_other_route_and_identifies_nobody(
	monkeypatch, live, scheme, path, cookie_user
):
	store, token = live
	frappe = install(monkeypatch, store, path=path, header=f"{scheme} {token}", cookie_user=cookie_user)
	with pytest.raises(AuthenticationError):
		run_hooks(frappe)
	assert frappe.local.session.user == cookie_user
	assert auth.GRANT_FLAG not in frappe.local.flags and auth.TOKEN_FLAG not in frappe.local.flags


@pytest.mark.parametrize(
	"form",
	[
		{"cmd": "frappe.client.delete"},
		{"cmd": ""},
		{"cmd": "frappe.client.get_list", "jsonrpc": "2.0", "method": "tools/call"},
	],
)
def test_a_cmd_key_on_the_mcp_path_in_the_query_the_form_or_a_json_body_is_refused(monkeypatch, live, form):
	store, token = live
	frappe = install(monkeypatch, store, path=MCP, header=f"Bearer {token}", form=form)
	with pytest.raises(AuthenticationError):
		run_hooks(frappe)
	assert auth.GRANT_FLAG not in frappe.local.flags and frappe.local.session.user == "Guest"


def test_a_method_overridden_by_another_app_never_receives_our_token(monkeypatch, live):
	store, token = live
	frappe = install(monkeypatch, store, header=f"Bearer {token}", override="other_app.mcp.handle")
	with pytest.raises(AuthenticationError):
		run_hooks(frappe)
	assert frappe.local.session.user == "Guest"


def test_a_token_that_is_not_two_parts_is_not_ours_to_refuse_and_logs_nobody_in(monkeypatch, live):
	store, token = live
	for header in (
		f"Bearer  {token}",
		f"Bearer {token} x",
		f"Token {token}",
		f"Basic {token}",
		token,
		f"Bearer\t{token}",
	):
		frappe = install(monkeypatch, store, header=header)
		run_hooks(frappe)
		assert frappe.local.session.user == "Guest" and auth.GRANT_FLAG not in frappe.local.flags, header


def test_the_token_is_read_only_from_the_authorization_header(monkeypatch, live):
	store, token = live
	frappe = install(
		monkeypatch, store, form={"access_token": token, "Authorization": f"Bearer {token}", "token": token}
	)
	run_hooks(frappe)
	assert frappe.local.session.user == "Guest" and auth.GRANT_FLAG not in frappe.local.flags


def test_a_bearer_token_that_is_not_ours_is_left_to_frappe(monkeypatch, live):
	store, _ = live
	for path in (MCP, "/api/resource/Item"):
		frappe = install(monkeypatch, store, path=path, header="Bearer " + "a" * 30)
		run_hooks(frappe)
		assert frappe.get_request_header("Authorization") == "Bearer " + "a" * 30
		assert auth.TOKEN_FLAG not in frappe.local.flags and frappe.local.session.user == "Guest"


def test_a_request_without_a_header_passes_through_untouched(monkeypatch, live):
	store, _ = live
	frappe = install(monkeypatch, store, path="/api/resource/Item", cookie_user="bob@example.com")
	run_hooks(frappe)
	assert frappe.local.session.user == "bob@example.com" and not frappe.local.flags


def test_an_invalid_expired_or_revoked_token_on_the_mcp_path_identifies_nobody_and_gets_our_401(
	monkeypatch, live
):
	store, token = live
	grant = next(iter(store.grants.values()))
	bad = [
		token[:-1] + ("a" if token[-1] != "a" else "b"),
		"faa_at_" + "0" * 32 + "." + "a" * 43,
		"faa_garbage",
	]
	for presented in bad:
		frappe = install(monkeypatch, store, header=f"Bearer {presented}", cookie_user="bob@example.com")
		run_hooks(frappe)
		assert frappe.local.session.user == "bob@example.com" and auth.GRANT_FLAG not in frappe.local.flags
		reply = auth.mcp_gate(
			store.get_settings(), None, frappe.local.flags.get(auth.TOKEN_FLAG) is not None, "Guest"
		)
		assert reply.status == 401 and reply.headers["WWW-Authenticate"].startswith(
			'Bearer error="invalid_token", resource_metadata='
		)
	grant["access_expires"] = NOW - 1
	frappe = install(monkeypatch, store, header=f"Bearer {token}")
	run_hooks(frappe)
	assert auth.GRANT_FLAG not in frappe.local.flags and frappe.local.session.user == "Guest"
	grant["access_expires"], grant["revoked"] = NOW + 100, True
	frappe = install(monkeypatch, store, header=f"Bearer {token}")
	run_hooks(frappe)
	assert auth.GRANT_FLAG not in frappe.local.flags


def test_while_the_module_is_off_a_token_logs_nobody_in(monkeypatch, live):
	store, token = live
	store.settings = type(store.settings)(False, BASE)
	frappe = install(monkeypatch, store, header=f"Bearer {token}")
	run_hooks(frappe)
	assert frappe.local.session.user == "Guest" and auth.GRANT_FLAG not in frappe.local.flags
	assert auth.mcp_gate(store.get_settings(), None, True, "Guest").status == 403


def test_the_mcp_gate_answers_401_or_403_or_lets_a_valid_token_through():
	store = make_store()
	missing = auth.mcp_gate(store.get_settings(), None, False, "Guest")
	assert missing.status == 401 and missing.headers["WWW-Authenticate"].startswith(
		"Bearer resource_metadata="
	)
	assert 'error="' not in missing.headers["WWW-Authenticate"]
	assert missing.headers["Cache-Control"] == "no-store" and missing.headers["Pragma"] == "no-cache"
	assert auth.mcp_gate(store.get_settings(), {"user": USER}, True, USER) is None
	off = type(store.settings)(False, BASE)
	assert auth.mcp_gate(off, {"user": USER}, True, USER).status == 403


def test_parse_bearer_reads_the_header_as_frappe_does():
	assert auth.parse_bearer("Bearer abc") == "abc" and auth.parse_bearer("BEARER abc") == "abc"
	for header in ("Bearer", "Bearer  abc", "Bearer a b", "Basic abc", "abc", "", None):
		assert auth.parse_bearer(header) is None


def test_the_users_ip_restriction_is_checked_before_the_user_is_logged_in(monkeypatch, live):
	store, token = live
	frappe = install(monkeypatch, store, header=f"Bearer {token}")
	run_hooks(frappe)
	assert frappe.ip_checks == [USER] and frappe.local.session.user == USER
	frappe = install(monkeypatch, store, header=f"Bearer {token}", restricted=(USER,))
	with pytest.raises(AuthenticationError):
		run_hooks(frappe)
	assert frappe.local.session.user == "Guest" and auth.GRANT_FLAG not in frappe.local.flags


def test_a_frappe_without_the_ip_check_function_still_logs_the_user_in(monkeypatch, live):
	store, token = live
	frappe = install(monkeypatch, store, header=f"Bearer {token}")
	del frappe.auth.validate_ip_address
	run_hooks(frappe)
	assert frappe.local.session.user == USER


def test_the_gate_refuses_a_session_that_is_not_the_tokens_user():
	store = make_store()
	for session_user in ("Guest", "bob@example.com", "", None):
		reply = auth.mcp_gate(store.get_settings(), {"user": USER}, True, session_user)
		assert reply.status == 401 and reply.headers["WWW-Authenticate"].startswith("Bearer error=")
