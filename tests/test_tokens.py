import pytest

from foss_agent_access import tokens


def test_a_token_has_a_random_id_and_256_bits_of_secret():
	ident = tokens.new_id()
	token, digest = tokens.mint(tokens.ACCESS, ident)
	assert len(ident) == 32 and int(ident, 16) >= 0  # 128 bits
	prefix, secret = token.split(".")
	assert prefix == f"faa_at_{ident}" and len(secret) == 43  # 256 bits of url-safe base64
	assert digest == tokens.digest(token) and len(digest) == 64 and token not in digest
	seen = {tokens.mint(tokens.REFRESH, ident)[0] for _ in range(100)}
	assert len(seen) == 100


def test_parse_accepts_only_a_well_formed_token_of_the_asked_kind():
	ident = tokens.new_id()
	token, _ = tokens.mint(tokens.REFRESH, ident)
	assert tokens.parse(token, tokens.REFRESH) == ident
	assert tokens.parse(token, tokens.ACCESS) is None
	for bad in [
		token + "\n",
		token + "x",
		" " + token,
		token[:-1],
		token.replace("faa_", "xaa_"),
		token.replace(ident, ident.upper()),
		"faa_rt_" + ident,
		"faa_rt_.abc",
		"",
		None,
		5,
		["a"],
	]:
		assert tokens.parse(bad, tokens.REFRESH) is None, bad


def test_only_the_prefix_makes_a_token_ours():
	assert tokens.looks_ours("faa_at_anything")
	assert not tokens.looks_ours("abc") and not tokens.looks_ours(None) and not tokens.looks_ours("")


def test_equal_compares_strings_only(monkeypatch):
	calls = []
	real = tokens.hmac.compare_digest
	monkeypatch.setattr(tokens.hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b))
	assert tokens.equal("abc", "abc") and not tokens.equal("abc", "abd")
	assert calls, "the comparison must go through hmac.compare_digest"
	assert not tokens.equal("abc", None) and not tokens.equal(None, None) and not tokens.equal(b"a", b"a")
	assert tokens.equal("é", "é") and not tokens.equal("é", "e")


def test_s256_matches_the_rfc_7636_example():
	assert (
		tokens.s256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
		== "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	)


@pytest.mark.parametrize(
	("value", "ok"),
	[
		("a" * 43, True),
		("a" * 128, True),
		("a" * 42, False),
		("a" * 129, False),
		("a" * 42 + "!", False),
		("a" * 42 + " ", False),
		("a" * 42 + "\n", False),
		("a" * 43 + "é", False),
		("-._~" * 11, True),
		(None, False),
		(b"a" * 43, False),
		("", False),
	],
)
def test_pkce_values_are_43_to_128_unreserved_characters(value, ok):
	assert tokens.valid_pkce_value(value) is ok
