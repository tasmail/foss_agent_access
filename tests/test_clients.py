import pytest

from foss_agent_access import clients, known_assistants
from tests.fakes import FakeStore

PINNED = {
	"name": "Example Assistant",
	"client_id": "https://assistant.example/client.json",
	"redirect_uris": [
		"https://assistant.example/callback",
		"http://localhost/callback",
		"http://127.0.0.1/callback",
	],
	"loopback": True,
}
EXACT_ONLY = {
	"name": "Fixed Port Assistant",
	"client_id": "https://fixed.example/client.json",
	"redirect_uris": ["http://127.0.0.1:33418/", "https://fixed.example/redirect"],
	"loopback": False,
}


@pytest.fixture
def pinned(monkeypatch):
	monkeypatch.setattr(known_assistants, "KNOWN_ASSISTANTS", [PINNED, EXACT_ONLY])


def client(entry=PINNED):
	return clients.Client(
		entry["client_id"], entry["name"], tuple(entry["redirect_uris"]), entry["loopback"], True
	)


def test_the_real_pinned_list_is_well_formed():
	clients.validate_known(known_assistants.KNOWN_ASSISTANTS)


def test_a_pinned_client_is_found_by_its_exact_client_id(pinned):
	found = clients.find_client(PINNED["client_id"], FakeStore())
	assert found.pinned and found.name == "Example Assistant" and found.loopback
	assert clients.find_client(PINNED["client_id"] + "/", FakeStore()) is None
	assert clients.find_client(PINNED["client_id"].upper(), FakeStore()) is None


def test_an_administrator_added_client_is_found_with_its_adder():
	store = FakeStore()
	store.add_admin_client("aac_abc", "Team Bot", ["https://bot.example/cb"], added_by="boss@example.com")
	found = clients.find_client("aac_abc", store)
	assert (found.name, found.pinned, found.added_by) == ("Team Bot", False, "boss@example.com")
	assert clients.find_client("aac_missing", store) is None


@pytest.mark.parametrize("value", [None, 5, b"aac_x", "", "x" * 10000, ["a"], {"a": 1}, "aac_" + "x" * 600])
def test_odd_client_ids_are_unknown_not_errors(value):
	assert clients.find_client(value, FakeStore()) is None


def test_a_client_id_that_is_not_ours_never_reaches_the_table():
	class Boom(FakeStore):
		def get_admin_client(self, client_id):
			raise AssertionError("looked up")

	assert clients.find_client("https://evil.example/client.json", Boom()) is None


def test_redirect_match_is_exact(pinned):
	c = client(EXACT_ONLY)
	assert clients.redirect_allowed(c, "https://fixed.example/redirect")
	for bad in [
		"https://fixed.example/redirect/",
		"https://fixed.example/redirect/more",
		"https://fixed.example/redirect?x=1",
		"https://fixed.example/redirec",
		"https://FIXED.example/redirect",
		"http://fixed.example/redirect",
		"https://fixed.example:443/redirect",
		"https://fixed.example/redirect#frag",
		"https://fixed.example/%72edirect",
		"https://fixed.example@evil.example/redirect",
		"https://evil.example/redirect",
		"https://fixed.example/redirect ",
		" https://fixed.example/redirect",
		"https://fixed.example.evil.example/redirect",
		"",
		None,
		7,
		"https://fixed.example/" + "a" * 3000,
	]:
		assert not clients.redirect_allowed(c, bad), bad


def test_a_registered_prefix_does_not_match_a_longer_uri(pinned):
	c = clients.Client("aac_x", "X", ("https://x.example/cb",), False, False)
	assert not clients.redirect_allowed(c, "https://x.example/cb2")
	assert not clients.redirect_allowed(c, "https://x.example/cb/../other")


def test_loopback_matches_any_port_only_for_a_loopback_client(pinned):
	loop, fixed = client(PINNED), client(EXACT_ONLY)
	for ok in [
		"http://localhost/callback",
		"http://localhost:8787/callback",
		"http://127.0.0.1:54321/callback",
		"http://LOCALHOST:1/callback",
	]:
		assert clients.redirect_allowed(loop, ok), ok
	assert clients.redirect_allowed(fixed, "http://127.0.0.1:33418/")
	assert not clients.redirect_allowed(fixed, "http://127.0.0.1:33419/")
	assert not clients.redirect_allowed(fixed, "http://127.0.0.1/")


def test_loopback_rule_refuses_everything_else(pinned):
	loop = client(PINNED)
	for bad in [
		"http://localhost:8787/other",
		"http://localhost:8787/callback?x=1",
		"http://localhost:8787/callback#f",
		"http://[::1]:8787/callback",
		"http://localhost.evil.example/callback",
		"http://127.0.0.1.evil.example/callback",
		"http://localhost:80@evil.example/callback",
		"http://user@localhost:8787/callback",
		"http://localhost:99999/callback",
		"http://localhost:abc/callback",
		"https://localhost:8787/callback",
		"http://0.0.0.0:8787/callback",
		"http://evil.example:8787/callback",
		"http://[::1/callback",
	]:
		assert not clients.redirect_allowed(loop, bad), bad
	# 127.0.0.1 is registered, localhost is a different host name
	assert not clients.redirect_allowed(
		clients.Client("aac_y", "Y", ("http://127.0.0.1/cb",), True, False), "http://localhost:1/cb"
	)


def test_ipv6_loopback_needs_its_own_registration():
	c = clients.Client("aac_z", "Z", ("http://[::1]/cb",), True, False)
	assert clients.redirect_allowed(c, "http://[::1]:4000/cb")
	assert not clients.redirect_allowed(c, "http://[::2]:4000/cb")


@pytest.mark.parametrize(
	("uri", "loopback", "ok"),
	[
		("https://x.example/cb", False, True),
		("https://x.example/cb?a=1", False, True),
		("http://x.example/cb", False, False),
		("http://x.example/cb", True, False),
		("http://127.0.0.1/cb", False, False),
		("http://127.0.0.1/cb", True, True),
		("http://localhost:8080/cb", True, True),
		("http://[::1]/cb", True, True),
		("https://*.example/cb", False, False),
		("https://x.example/cb#f", False, False),
		("https://x.example/cb#", False, False),
		("https://u:p@x.example/cb", False, False),
		("x.example/cb", False, False),
		("ftp://x.example/cb", False, False),
		("javascript:alert(1)", False, False),
		("https://x.example/a b", False, False),
		("https://x.example/a\\b", False, False),
		("https:///cb", False, False),
		("https://x.example:99999/cb", False, False),
		("", False, False),
		(None, False, False),
	],
)
def test_registration_of_a_redirect_uri(uri, loopback, ok):
	assert (clients.check_redirect_uri(uri, loopback) is None) is ok


def test_registration_checks_name_list_and_pinned_names(pinned):
	clients.validate_registration("Team Bot", ["https://bot.example/cb"], False)
	for name, uris in [
		("", ["https://bot.example/cb"]),
		(None, ["https://bot.example/cb"]),
		(5, ["https://bot.example/cb"]),
		("  ", ["https://bot.example/cb"]),
		("x" * 141, ["https://bot.example/cb"]),
		("example assistant", ["https://bot.example/cb"]),
		(" EXAMPLE ASSISTANT ", ["https://bot.example/cb"]),
		("Team Bot", []),
		("Team Bot", ["https://bot.example/cb", "https://bot.example/cb"]),
		("Team Bot", ["http://bot.example/cb"]),
	]:
		with pytest.raises(ValueError):
			clients.validate_registration(name, uris, False)


def test_known_list_validation_rejects_bad_entries():
	good = dict(PINNED)
	clients.validate_known([good])
	for change in [
		{"client_id": "http://assistant.example/client.json"},
		{"client_id": "https://assistant.example/client.json#f"},
		{"client_id": "https://assistant.example/client.json#"},
		{"client_id": "https://assistant.example/client.json?x=1"},
		{"client_id": "https://assistant.example/client.json?"},
		{"client_id": "https://user@assistant.example/client.json"},
		{"client_id": "https://user:pw@assistant.example/client.json"},
		{"client_id": "https://assistant.example"},
		{"client_id": "https://assistant.example/"},
		{"client_id": "https://assistant.example/a/./client.json"},
		{"client_id": "https://assistant.example/a/../client.json"},
		{"client_id": "https://assistant.example/a/%2e%2E/client.json"},
		{"client_id": "https://assistant.example/a b.json"},
		{"client_id": "https://assistant.example/a\nb.json"},
		{"client_id": "https://assistant.example/a\\b.json"},
		{"client_id": "https://localhost/client.json"},
		{"client_id": "https://127.0.0.1/client.json"},
		{"client_id": "https://[::1]/client.json"},
		{"client_id": "https://intranet/client.json"},
		{"client_id": "https://assistant.example:99999/client.json"},
		{"client_id": "https://assistant.example/" + "a" * 500},
		{"client_id": "aac_notaurl"},
		{"client_id": None},
		{"client_id": 5},
		{"name": ""},
		{"name": "  "},
		{"name": " Padded "},
		{"name": None},
		{"name": 5},
		{"name": "x" * 141},
		{"loopback": None},
		{"loopback": 1},
		{"loopback": "yes"},
		{"redirect_uris": []},
		{"redirect_uris": None},
		{"redirect_uris": "https://a.example/cb"},
		{"redirect_uris": ["https://a.example/cb", "https://a.example/cb"]},
		{"redirect_uris": [None]},
		{"redirect_uris": ["http://evil.example/cb"]},
		{"redirect_uris": ["https://x.example/cb#f"]},
		{"loopback": False, "redirect_uris": ["http://localhost/callback"]},
	]:
		with pytest.raises(ValueError):
			clients.validate_known([{**good, **change}])
	for odd in (None, 5, "x", ["x"], {"name": "A"}):
		with pytest.raises(ValueError):
			clients.validate_known([odd])
	clients.validate_known([{**good, "client_id": "https://assistant.example/" + "a" * 400}])
	with pytest.raises(ValueError):
		clients.validate_known([good, good])
	with pytest.raises(ValueError):
		clients.validate_known([good, {**good, "client_id": "https://other.example/c.json"}])
	with pytest.raises(ValueError):
		clients.validate_known([{**good, "extra": 1}])
	with pytest.raises(ValueError):
		clients.validate_known(
			[{**good, "name": "EXAMPLE assistant", "client_id": "https://other.example/c.json"}, good]
		)


def test_origins_are_the_https_origins_of_registered_uris(pinned):
	store = FakeStore()
	store.add_admin_client(
		"aac_a", "A", ["https://Bot.Example:8443/cb", "http://127.0.0.1/cb"], loopback=True
	)
	store.add_admin_client("aac_b", "B", ["https://Default.Example:443/cb", "https://[::1]:9/cb"])
	assert clients.origins(store) == {
		"https://assistant.example",
		"https://fixed.example",
		"https://bot.example:8443",
		"https://default.example",
		"https://[::1]:9",
	}


def test_client_ids_are_random_and_prefixed():
	ids = {clients.new_client_id() for _ in range(50)}
	assert len(ids) == 50 and all(i.startswith("aac_") and len(i) > 20 for i in ids)


def test_the_loopback_rule_never_applies_to_a_registered_non_loopback_host():
	c = clients.Client("aac_w", "W", ("http://evil.example/cb",), True, False)
	assert not clients.redirect_allowed(c, "http://evil.example:81/cb")


def test_a_client_edit_ends_the_grants_only_when_addresses_or_the_loopback_rule_change():
	assert not clients.grants_must_end(["https://a.example/cb"], 0, ["https://a.example/cb"], False)
	assert clients.grants_must_end(["https://a.example/cb"], 0, ["https://a.example/cb2"], 0)
	assert clients.grants_must_end(
		["https://a.example/cb"], 0, ["https://a.example/cb", "https://b.example/cb"], 0
	)
	assert clients.grants_must_end(["https://a.example/cb"], 0, [], 0)
	assert clients.grants_must_end(["http://127.0.0.1/cb"], 0, ["http://127.0.0.1/cb"], 1)
	assert clients.grants_must_end(["http://127.0.0.1/cb"], 1, ["http://127.0.0.1/cb"], 0)
	assert not clients.grants_must_end(("a",), None, ["a"], 0)


def test_the_name_is_trimmed():
	assert clients.clean_name("  Team Bot ") == "Team Bot" and clients.clean_name(None) is None
