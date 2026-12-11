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
		"scopes_supported": ["agent.read", "agent.draft"],
		"bearer_methods_supported": ["header"],
	}


def test_authorization_server_metadata_advertises_only_what_is_implemented():
	doc = metadata.authorization_server_metadata(BASE)
	assert doc["issuer"] == BASE
	assert doc["response_types_supported"] == ["code"]
	assert doc["grant_types_supported"] == ["authorization_code", "refresh_token"]
	assert doc["code_challenge_methods_supported"] == ["S256"]
	assert doc["token_endpoint_auth_methods_supported"] == ["none"]
	assert doc["client_id_metadata_document_supported"] is True
	assert doc["authorization_response_iss_parameter_supported"] is True
	assert doc["scopes_supported"] == ["agent.read", "agent.draft"]
	assert doc["revocation_endpoint_auth_methods_supported"] == ["none"]
	for url in ("authorization_endpoint", "token_endpoint", "revocation_endpoint"):
		assert doc[url].startswith(BASE + "/api/method/foss_agent_access.api.")


def test_there_is_no_registration_introspection_or_userinfo_endpoint():
	doc = metadata.authorization_server_metadata(BASE)
	for key in ("registration_endpoint", "introspection_endpoint", "userinfo_endpoint", "jwks_uri"):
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
	],
)
def test_public_address_is_normalised(value, expected):
	assert metadata.normalize_public_address(value) == expected


@pytest.mark.parametrize(
	"value",
	[
		"",
		None,
		"http://erp.example.com",
		"erp.example.com",
		"https://erp.example.com/path",
		"https://erp.example.com/?a=1",
		"https://erp.example.com?",
		"https://erp.example.com#",
		"https://erp.example.com/#x",
		"https://user@erp.example.com",
		"https://erp.example.com:99999",
		"https://[::1",
		"https://erp.example.com:443",
		"https://erp.example.com:0",
		"https://erp.example.com.",
		"https://erp.example.com.:8443",
		"https://\u00e9rp.example.com",
		"https://erp.example.com:abc",
		"https:///x",
	],
)
def test_public_address_must_be_a_plain_https_origin(value):
	with pytest.raises(ValueError):
		metadata.normalize_public_address(value)


def test_the_module_is_inert_unless_switched_on_with_a_valid_address():
	assert metadata.active_address(Settings(True, BASE)) == BASE
	assert metadata.active_address(Settings(False, BASE)) is None
	assert metadata.active_address(Settings(True, "")) is None
	assert metadata.active_address(Settings(True, "http://erp.example.com")) is None


@pytest.mark.parametrize("kind", ["resource", "server"])
def test_metadata_routes_answer_403_while_off(kind):
	for settings in (Settings(False, BASE), Settings(True, ""), Settings()):
		reply = metadata.document_reply(kind, settings)
		assert reply.status == 403
		assert reply.headers["Cache-Control"] == "no-store"
		assert "issuer" not in reply.body and "resource" not in reply.body


def test_metadata_routes_answer_json_while_on():
	reply = metadata.document_reply("resource", Settings(True, BASE))
	assert reply.status == 200 and reply.content_type == "application/json"
	assert json.loads(reply.body)["resource"].endswith("/foss_agent_access.mcp.handle")
	assert json.loads(metadata.document_reply("server", Settings(True, BASE)).body)["issuer"] == BASE


def test_the_401_challenge_points_at_the_resource_metadata():
	assert metadata.www_authenticate(BASE) == (
		'Bearer resource_metadata="https://erp.example.com/api/method/foss_agent_access.api.protected_resource_metadata",'
		' scope="agent.read"'
	)
	assert metadata.www_authenticate(BASE, token_rejected=True).startswith(
		'Bearer error="invalid_token", resource_metadata='
	)
	reply = metadata.unauthorized(BASE)
	assert reply.status == 401
	assert reply.headers["WWW-Authenticate"].startswith("Bearer resource_metadata=")
	assert reply.headers["Cache-Control"] == "no-store" and reply.headers["Pragma"] == "no-cache"
	assert json.loads(metadata.unauthorized(BASE, True).body)["error"] == "invalid_token"


def test_a_non_default_port_is_kept_and_the_switch_off_is_detected():
	assert metadata.normalize_public_address("https://erp.example.com:444") == "https://erp.example.com:444"
	assert (
		metadata.switched_off(1, 0)
		and metadata.switched_off(True, False)
		and metadata.switched_off("1", None)
	)
	assert (
		not metadata.switched_off(0, 0)
		and not metadata.switched_off(None, 0)
		and not metadata.switched_off(1, 1)
	)
	assert not metadata.switched_off(0, 1)
