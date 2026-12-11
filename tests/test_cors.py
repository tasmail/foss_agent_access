import sys
import types

from foss_agent_access import config, cors
from foss_agent_access.config import Settings
from tests.fakes import FakeStore

ORIGINS = {"https://assistant.example"}
ORIGIN = "https://assistant.example"


def test_a_registered_origin_gets_its_own_origin_back_and_no_credentials():
	headers = cors.headers_for(ORIGIN, config.TOKEN_PATH, ORIGINS)
	assert headers["Access-Control-Allow-Origin"] == ORIGIN
	assert "Vary" not in headers  # added separately, on every response of ours, by `add_headers`
	assert "Access-Control-Allow-Credentials" not in headers
	assert "WWW-Authenticate" in headers["Access-Control-Expose-Headers"]
	assert "Session" not in cors.ALLOWED_HEADERS + cors.EXPOSED_HEADERS
	assert "Access-Control-Allow-Headers" not in headers


def test_a_preflight_allows_the_assistant_headers():
	headers = cors.headers_for(ORIGIN, config.MCP_PATH, ORIGINS, preflight=True)
	for name in ("Authorization", "MCP-Protocol-Version", "Mcp-Method", "Mcp-Name", "Content-Type"):
		assert name in headers["Access-Control-Allow-Headers"]


def test_another_origin_or_a_non_origin_gets_nothing():
	for origin in (
		"https://evil.example",
		"https://assistant.example.evil.example",
		"http://assistant.example",
		"*",
		"null",
		"",
		None,
		5,
	):
		assert cors.headers_for(origin, config.TOKEN_PATH, ORIGINS) == {}


def test_only_our_routes_get_headers_and_exactly_these():
	assert cors.headers_for(ORIGIN, "/api/resource/Item", ORIGINS) == {}
	assert cors.headers_for(ORIGIN, "/api/method/frappe.client.get_list", ORIGINS) == {}
	assert cors.headers_for(ORIGIN, config.AUTHORIZE_PATH, ORIGINS) == {}
	assert cors.headers_for(ORIGIN, config.CONSENT_PATH, ORIGINS) == {}
	for path in (config.PRM_PATH, config.ASM_PATH, config.TOKEN_PATH, config.REVOKE_PATH, config.MCP_PATH):
		assert cors.headers_for(ORIGIN, path, ORIGINS)
	for path in (
		"/.well-known/oauth-authorization-server",
		"/.well-known/oauth-protected-resource",
		"/.well-known/oauth-protected-resource" + config.MCP_PATH,
	):
		assert cors.headers_for(ORIGIN, path, ORIGINS), path
	for path in (
		"/.well-known/security.txt",
		"/.well-known/oauth-anything",
		"/.well-known/oauth-protected-resource/other",
		"/.well-known/oauth-authorization-server/x",
		config.MCP_PATH + "/",
		None,
	):
		assert cors.headers_for(ORIGIN, path, ORIGINS) == {}, path


class Headers(dict):
	"""Enough of werkzeug's headers: item assignment replaces, `add` appends."""

	def __init__(self):
		super().__init__()
		self.added = []

	def add(self, name, value):
		self.added.append((name, value))


class Response:
	def __init__(self):
		self.headers = Headers()


class Request:
	def __init__(self, path, origin=ORIGIN, method="GET"):
		self.path, self.method = path, method
		self.headers = {"Origin": origin} if origin else {}


def install_store(monkeypatch, store):
	module = types.ModuleType("foss_agent_access.store")
	module.FrappeStore = lambda: store
	monkeypatch.setitem(sys.modules, "foss_agent_access.store", module)


def test_the_hook_adds_headers_for_a_registered_origin_while_on(monkeypatch):
	store = FakeStore()
	store.add_admin_client("aac_a", "A", ["https://assistant.example/cb"])
	install_store(monkeypatch, store)
	response = Response()
	cors.add_headers(response, Request(config.TOKEN_PATH))
	assert response.headers["Access-Control-Allow-Origin"] == ORIGIN
	assert response.headers.added == [("Vary", "Origin")]
	response = Response()
	cors.add_headers(response, Request(config.MCP_PATH, method="OPTIONS"))
	assert "Access-Control-Allow-Methods" in response.headers


def test_the_hook_adds_only_vary_for_other_origins_or_no_origin_or_while_off(monkeypatch):
	store = FakeStore()
	store.add_admin_client("aac_a", "A", ["https://assistant.example/cb"])
	install_store(monkeypatch, store)
	for request in (Request(config.TOKEN_PATH, "https://evil.example"), Request(config.TOKEN_PATH, None)):
		response = Response()
		cors.add_headers(response, request)
		assert dict(response.headers) == {} and response.headers.added == [("Vary", "Origin")]
	store.settings = Settings(False, "https://erp.example.com")
	response = Response()
	cors.add_headers(response, Request(config.TOKEN_PATH))
	assert dict(response.headers) == {} and response.headers.added == [("Vary", "Origin")]


def test_the_hook_does_nothing_off_our_routes_or_without_a_response(monkeypatch):
	install_store(monkeypatch, FakeStore())
	response = Response()
	cors.add_headers(response, Request("/app", ORIGIN))
	assert dict(response.headers) == {} and response.headers.added == []
	cors.add_headers(None, Request(config.TOKEN_PATH))  # Frappe passes None after an HTTP exception
