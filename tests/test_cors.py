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
	assert headers["Vary"] == "Origin"
	assert "Access-Control-Allow-Credentials" not in headers
	assert "WWW-Authenticate" in headers["Access-Control-Expose-Headers"]
	assert "Access-Control-Allow-Headers" not in headers


def test_a_preflight_allows_the_assistant_headers():
	headers = cors.headers_for(ORIGIN, config.MCP_PATH, ORIGINS, preflight=True)
	for name in ("Authorization", "MCP-Protocol-Version", "Mcp-Session-Id", "Content-Type"):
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


def test_only_our_routes_get_headers():
	assert cors.headers_for(ORIGIN, "/api/resource/Item", ORIGINS) == {}
	assert cors.headers_for(ORIGIN, "/api/method/frappe.client.get_list", ORIGINS) == {}
	assert cors.headers_for(ORIGIN, config.AUTHORIZE_PATH, ORIGINS) == {}
	for path in (config.PRM_PATH, config.ASM_PATH, config.TOKEN_PATH, config.REVOKE_PATH, config.MCP_PATH):
		assert cors.headers_for(ORIGIN, path, ORIGINS)
	assert cors.headers_for(ORIGIN, "/.well-known/oauth-authorization-server", ORIGINS)
	assert cors.headers_for(ORIGIN, "/.well-known/oauth-protected-resource/x", ORIGINS)
	assert cors.headers_for(ORIGIN, "/.well-known/security.txt", ORIGINS) == {}


class Response:
	def __init__(self):
		self.headers = {}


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
	response = Response()
	cors.add_headers(response, Request(config.MCP_PATH, method="OPTIONS"))
	assert "Access-Control-Allow-Methods" in response.headers


def test_the_hook_does_nothing_for_other_origins_other_routes_or_while_off(monkeypatch):
	store = FakeStore()
	store.add_admin_client("aac_a", "A", ["https://assistant.example/cb"])
	install_store(monkeypatch, store)
	for request in (
		Request(config.TOKEN_PATH, "https://evil.example"),
		Request("/app", ORIGIN),
		Request(config.TOKEN_PATH, None),
	):
		response = Response()
		cors.add_headers(response, request)
		assert response.headers == {}
	store.settings = Settings(False, "https://erp.example.com")
	response = Response()
	cors.add_headers(response, Request(config.TOKEN_PATH))
	assert response.headers == {}
