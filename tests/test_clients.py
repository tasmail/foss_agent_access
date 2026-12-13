import json
import time

import pytest

from foss_agent_access import clients, config
from tests.fakes import FakeStore

LOOP = clients.Client("aac_l", "Loop", ("http://localhost/callback", "https://fixed.example/redirect"))


def register(store=None, **metadata):
	store = store or FakeStore()
	body = {"client_name": "Claude", "redirect_uris": ["https://claude.example/cb"], **metadata}
	reply = clients.register(json.dumps({k: v for k, v in body.items() if v is not None}).encode(), store)
	return reply, json.loads(reply.body), store


def test_a_public_client_registers_and_is_found_by_its_new_id():
	reply, data, store = register(
		token_endpoint_auth_method="none", grant_types=["authorization_code", "refresh_token"]
	)
	assert reply.status == 201 and reply.headers["Cache-Control"] == "no-store"
	assert data["client_id"].startswith("aac_") and data["token_endpoint_auth_method"] == "none"
	assert "client_secret" not in data
	found = clients.find_client(data["client_id"], store)
	assert found == clients.Client(data["client_id"], "Claude", ("https://claude.example/cb",))


def test_a_client_without_a_name_is_named_after_its_redirect_host():
	assert register(client_name=None)[1]["client_name"] == "claude.example"
	assert register(client_name="  ")[1]["client_name"] == "claude.example"


def test_control_and_bidi_characters_are_removed_from_the_name_and_it_is_capped():
	assert register(client_name="Cl\u202eaude\u200b\x07\u2028\u2029 ")[1]["client_name"] == "Claude"
	assert register(client_name="C\u0301\u0301\u0301laude")[1]["client_name"] == "Claude"
	assert register(client_name="x" * 500)[1]["client_name"] == "x" * clients.MAX_NAME


@pytest.mark.parametrize(
	("metadata", "error"),
	[
		({"redirect_uris": None}, "invalid_redirect_uri"),
		({"redirect_uris": []}, "invalid_redirect_uri"),
		({"redirect_uris": "https://a.example/cb"}, "invalid_redirect_uri"),
		({"redirect_uris": ["https://a.example/cb"] * 2}, "invalid_redirect_uri"),
		({"redirect_uris": [f"https://a.example/{i}" for i in range(11)]}, "invalid_redirect_uri"),
		({"redirect_uris": ["http://a.example/cb"]}, "invalid_redirect_uri"),
		({"redirect_uris": [{"uri": 1}]}, "invalid_redirect_uri"),
		({"token_endpoint_auth_method": "client_secret_basic"}, "invalid_client_metadata"),
		({"grant_types": ["client_credentials"]}, "invalid_client_metadata"),
		({"grant_types": []}, "invalid_client_metadata"),
		({"response_types": ["token"]}, "invalid_client_metadata"),
		({"client_name": 5}, "invalid_client_metadata"),
	],
)
def test_bad_metadata_is_refused_and_nothing_is_stored(metadata, error):
	reply, data, store = register(**metadata)
	assert reply.status == 400 and data["error"] == error and store.clients == {}


@pytest.mark.parametrize("body", [b"", b"{", b"[]", b'"x"', b"\xff", b"[" * 100_000])
def test_a_body_that_is_not_a_json_object_is_refused(body):
	reply = clients.register(body, FakeStore())
	assert reply.status == 400 and json.loads(reply.body)["error"] == "invalid_client_metadata"


def test_registration_is_refused_while_off_and_when_the_site_is_full(monkeypatch):
	store = FakeStore(disabled=True)
	assert register(store)[0].status == 403 and store.clients == {}
	monkeypatch.setattr(config, "MAX_CLIENTS", 1)
	store = FakeStore()
	first = register(store)[1]["client_id"]
	store.grants["g"] = {"client_id": first, "revoked": False, "refresh_expires": time.time() + 60}
	assert register(store)[0].status == 503 and list(store.clients) == [first]
	store.grants["g"]["revoked"] = True  # no live connection left: the old client makes room
	assert register(store)[0].status == 201 and first not in store.clients and len(store.clients) == 1
	assert len(store.deleted_unused) == 2


@pytest.mark.parametrize(
	("uri", "ok"),
	[
		("https://x.example/cb", True),
		("https://x.example/cb?a=1", True),
		("http://127.0.0.1/cb", True),
		("http://localhost:8080/cb", True),
		("http://[::1]/cb", True),
		("http://x.example/cb", False),
		("https://*.example/cb", False),
		("https://x.example/cb#f", False),
		("https://x.example/cb#", False),
		("https://u:p@x.example/cb", False),
		("x.example/cb", False),
		("ftp://x.example/cb", False),
		("javascript:alert(1)", False),
		("https://x.example/a b", False),
		("https://x.example/a\\b", False),
		("https:///cb", False),
		("https://x.example:99999/cb", False),
		("https://xn--e1afmkfd.example/cb", True),
		("https://пример.example/cb", False),
		("https://x.example/п", False),
		("https://claude.ai%2eevil.example/cb", False),
		("https://x.example/a%20b", True),
		("", False),
		(None, False),
	],
)
def test_a_redirect_uri_is_https_or_loopback_http(uri, ok):
	assert (clients.check_redirect_uri(uri) is None) is ok


@pytest.mark.parametrize("value", [None, 5, b"aac_x", "", "x" * 10000, ["a"], {"a": 1}, "aac_" + "x" * 600])
def test_odd_client_ids_are_unknown_not_errors(value):
	assert clients.find_client(value, FakeStore()) is None


def test_a_client_id_that_is_not_ours_never_reaches_the_table():
	class Boom(FakeStore):
		def get_client(self, client_id):
			raise AssertionError("looked up")

	assert clients.find_client("https://evil.example/client.json", Boom()) is None


def test_an_https_redirect_matches_exactly():
	assert clients.redirect_allowed(LOOP, "https://fixed.example/redirect")
	for bad in [
		"https://fixed.example/redirect/",
		"https://fixed.example/redirect?x=1",
		"https://FIXED.example/redirect",
		"http://fixed.example/redirect",
		"https://fixed.example:443/redirect",
		"https://fixed.example:8443/redirect",
		"https://fixed.example/redirect#frag",
		"https://fixed.example/%72edirect",
		"https://fixed.example@evil.example/redirect",
		"https://fixed.example/redirect ",
		"",
		None,
		7,
		"https://fixed.example/" + "a" * 3000,
	]:
		assert not clients.redirect_allowed(LOOP, bad), bad


def test_a_loopback_redirect_matches_with_any_port_and_nothing_else():
	for ok in ["http://localhost/callback", "http://localhost:8787/callback", "http://LOCALHOST:1/callback"]:
		assert clients.redirect_allowed(LOOP, ok), ok
	for bad in [
		"http://localhost:8787/other",
		"http://localhost:8787/callback?x=1",
		"http://localhost:8787/callback#f",
		"http://127.0.0.1:8787/callback",
		"http://localhost.evil.example/callback",
		"http://localhost:80@evil.example/callback",
		"http://localhost:99999/callback",
		"https://localhost:8787/callback",
		"http://[::1/callback",
	]:
		assert not clients.redirect_allowed(LOOP, bad), bad


def test_origins_are_the_https_origins_of_registered_uris():
	store = FakeStore()
	store.add_client("aac_a", "A", ["https://Bot.Example:8443/cb", "http://127.0.0.1/cb"])
	store.add_client("aac_b", "B", ["https://Default.Example:443/cb", "https://[::1]:9/cb"])
	assert clients.origins(store) == {
		"https://bot.example:8443",
		"https://default.example",
		"https://[::1]:9",
	}


def test_client_ids_are_random_and_prefixed():
	ids = {clients.new_client_id() for _ in range(50)}
	assert len(ids) == 50 and all(i.startswith("aac_") and len(i) > 20 for i in ids)
