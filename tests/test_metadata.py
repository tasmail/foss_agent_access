import json

import pytest

from foss_agent_access import config, metadata
from foss_agent_access.config import Settings

BASE = "https://erp.example.com"


def test_protected_resource_metadata_lists_the_four_fields():
	doc = metadata.protected_resource_metadata(BASE)
	assert doc == {
		"resource": BASE + "/api/method/foss_agent_access.mcp.handle",
		"authorization_servers": [BASE],
		"scopes_supported": ["agent"],
		"bearer_methods_supported": ["header"],
	}


def test_authorization_server_metadata_advertises_only_what_is_implemented():
	doc = metadata.authorization_server_metadata(BASE)
	assert doc["issuer"] == BASE
	assert doc["response_types_supported"] == ["code"]
	assert doc["grant_types_supported"] == ["authorization_code", "refresh_token"]
	assert doc["code_challenge_methods_supported"] == ["S256"]
	assert doc["token_endpoint_auth_methods_supported"] == ["none"]
	assert "client_id_metadata_document_supported" not in doc
	assert doc["registration_endpoint"] == BASE + "/api/method/foss_agent_access.api.register"
	assert doc["authorization_response_iss_parameter_supported"] is True
	assert doc["scopes_supported"] == ["agent"]
	assert doc["revocation_endpoint_auth_methods_supported"] == ["none"]
	for url in ("authorization_endpoint", "token_endpoint", "revocation_endpoint"):
		assert doc[url].startswith(BASE + "/api/method/foss_agent_access.api.")


def test_there_is_no_introspection_or_userinfo_endpoint():
	doc = metadata.authorization_server_metadata(BASE)
	for key in ("introspection_endpoint", "userinfo_endpoint", "jwks_uri"):
		assert key not in doc
	assert "introspect" not in json.dumps(doc) and "openid" not in json.dumps(doc)


def test_the_issuer_is_the_origin_the_metadata_url_is_built_from():
	doc = metadata.authorization_server_metadata(BASE)
	assert doc["issuer"] + config.WELL_KNOWN_ASM == BASE + "/.well-known/oauth-authorization-server"
	assert "/" not in doc["issuer"].removeprefix("https://")


@pytest.mark.parametrize(
	("value", "expected"),
	[
		("https://erp.example.com", "https://erp.example.com"),
		("  https://ERP.Example.com/ ", "https://erp.example.com"),
		("https://erp.example.com:8443", "https://erp.example.com:8443"),
		("https://erp.example.com:443", "https://erp.example.com"),
		("https://[::1]:8443", "https://[::1]:8443"),
	],
)
def test_the_site_address_is_normalised(value, expected):
	assert metadata.site_address(value) == expected


@pytest.mark.parametrize(
	"value",
	[
		"",
		None,
		"http://erp.example.com",
		"erp.example.com",
		"https://user@erp.example.com",
		"https://erp.example.com:99999",
		"https://[::1",
		"https:///x",
	],
)
def test_a_site_that_is_not_on_https_has_no_address(value):
	assert metadata.site_address(value) is None


def test_the_module_is_inert_when_disabled_or_not_on_https_and_says_why():
	assert metadata.active_address(Settings(False, BASE)) == BASE
	assert metadata.active_address(Settings(True, BASE)) is None
	assert metadata.active_address(Settings(False, "http://erp.example.com")) is None
	assert "switched off" in json.loads(metadata.off_reply(Settings(True, BASE)).body)["error_description"]
	hint = json.loads(metadata.off_reply(Settings(False, "http://erp.example.com")).body)["error_description"]
	assert "https" in hint and "http://erp.example.com" in hint


@pytest.mark.parametrize("kind", ["resource", "server"])
def test_metadata_routes_answer_403_while_off(kind):
	for settings in (Settings(True, BASE), Settings(False, "http://erp.example.com"), Settings()):
		reply = metadata.document_reply(kind, settings)
		assert reply.status == 403
		assert reply.headers["Cache-Control"] == "no-store"
		assert "issuer" not in reply.body and "resource" not in reply.body


def test_metadata_routes_answer_json_while_on():
	reply = metadata.document_reply("resource", Settings(False, BASE))
	assert reply.status == 200 and reply.content_type == "application/json"
	assert json.loads(reply.body)["resource"].endswith("/foss_agent_access.mcp.handle")
	assert json.loads(metadata.document_reply("server", Settings(False, BASE)).body)["issuer"] == BASE


def test_the_401_challenge_points_at_the_resource_metadata():
	assert metadata.www_authenticate(BASE) == (
		'Bearer resource_metadata="https://erp.example.com/api/method/foss_agent_access.api.protected_resource_metadata",'
		' scope="agent"'
	)
	assert metadata.www_authenticate(BASE, token_rejected=True).startswith(
		'Bearer error="invalid_token", resource_metadata='
	)
	reply = metadata.unauthorized(BASE)
	assert reply.status == 401
	assert reply.headers["WWW-Authenticate"].startswith("Bearer resource_metadata=")
	assert reply.headers["Cache-Control"] == "no-store" and reply.headers["Pragma"] == "no-cache"
	assert json.loads(metadata.unauthorized(BASE, True).body)["error"] == "invalid_token"
