import pytest

from foss_agent_access import clients, config, oauth, tokens
from tests.flow import (
	BASE,
	CLIENT_ID,
	NOW,
	REDIRECT,
	RESOURCE,
	USER,
	body,
	connect,
	get_code,
	make_store,
	new_pkce,
	q_all,
	refresh_form,
	token_form,
)


def redeem(store, code, verifier, now=NOW, **overrides):
	return oauth.token(token_form(code, verifier, **overrides), store, now)


def assert_error(reply, error, status=400):
	assert reply.status == status and body(reply)["error"] == error
	assert reply.headers["Cache-Control"] == "no-store" and reply.headers["Pragma"] == "no-cache"
	assert reply.content_type == "application/json"


def test_a_code_is_exchanged_for_tokens_that_are_stored_only_as_hashes():
	store = make_store()
	code, verifier, _ = get_code(store)
	reply = redeem(store, code, verifier)
	data = body(reply)
	assert (
		reply.status == 200
		and reply.headers["Cache-Control"] == "no-store"
		and reply.headers["Pragma"] == "no-cache"
	)
	assert data["token_type"] == "Bearer" and data["expires_in"] == 3600 and data["scope"] == "agent.read"
	access, refresh = data["access_token"], data["refresh_token"]
	ident = tokens.parse(access, tokens.ACCESS)
	assert ident == tokens.parse(refresh, tokens.REFRESH)
	grant = store.grants[ident]
	assert grant["access_token_hash"] == tokens.digest(access) and grant[
		"refresh_token_hash"
	] == tokens.digest(refresh)
	assert (
		access not in str(store.grants) and refresh not in str(store.grants) and code not in str(store.codes)
	)
	assert (grant["user"], grant["client_id"], grant["resource"], grant["scope"]) == (
		USER,
		CLIENT_ID,
		RESOURCE,
		"agent.read",
	)
	assert grant["access_expires"] == NOW + 3600 and grant["refresh_expires"] == NOW + 30 * 86400
	assert store.codes[tokens.parse(code, tokens.CODE)]["grant_name"] == ident


def test_a_code_is_valid_for_60_seconds_and_not_longer():
	store = make_store()
	code, verifier, _ = get_code(store)
	assert_error(redeem(store, code, verifier, NOW + 60.5), "invalid_grant")
	code, verifier, _ = get_code(store)
	assert redeem(store, code, verifier, NOW + 60).status == 200


def test_a_code_works_once_and_a_second_use_revokes_the_grant_minted_from_it():
	store = make_store()
	code, verifier, _ = get_code(store)
	first = body(redeem(store, code, verifier))
	assert oauth.authenticate(first["access_token"], store, BASE, NOW)
	assert_error(redeem(store, code, verifier), "invalid_grant")
	assert oauth.authenticate(first["access_token"], store, BASE, NOW) is None
	assert oauth.token(refresh_form(first["refresh_token"]), store, NOW).status == 400


def test_a_second_use_that_lost_the_race_finds_the_grant_and_revokes_it():
	store = make_store()
	code, verifier, _ = get_code(store)
	ident = tokens.parse(code, tokens.CODE)
	first = body(redeem(store, code, verifier))
	real_get = store.get_code
	reads = []

	def stale_first_read(name, for_update=False):
		row = real_get(name, for_update)
		reads.append(for_update)
		return (
			{**row, "used": False} if len(reads) == 1 else row
		)  # read before the first request claimed the code

	store.get_code = stale_first_read
	assert_error(redeem(store, code, verifier), "invalid_grant")
	assert reads == [False, True]  # the second read locks the row to see the grant
	assert oauth.authenticate(first["access_token"], store, BASE, NOW) is None
	assert store.codes[ident]["used"]


@pytest.mark.parametrize(
	"overrides",
	[
		{"code_verifier": None},
		{"code_verifier": "w" * 43},
		{"code_verifier": "short"},
		{"redirect_uri": None},
		{"redirect_uri": "https://assistant.example/callback/"},
		{"redirect_uri": "http://127.0.0.1:9/cb"},
		{"client_id": "aac_other"},
		{"resource": "https://other.example.com/api/method/foss_agent_access.mcp.handle"},
	],
)
def test_any_failed_redemption_burns_the_code(overrides):
	store = make_store()
	store.add_admin_client("aac_other", "Other", ["https://assistant.example/callback"])
	code, verifier, _ = get_code(store)
	reply = redeem(store, code, verifier, **overrides)
	assert reply.status == 400
	assert_error(redeem(store, code, verifier), "invalid_grant")
	assert not store.grants


def test_the_verifier_is_checked_against_an_s256_challenge_never_a_plain_one():
	store = make_store()
	code, verifier, _ = get_code(store)
	ident = tokens.parse(code, tokens.CODE)
	store.codes[ident]["code_challenge"] = verifier  # a code made with plain PKCE
	assert_error(redeem(store, code, verifier), "invalid_grant")


def test_a_wrong_verifier_burns_the_code_for_the_right_one_too():
	store = make_store()
	code, verifier, _ = get_code(store)
	other, _ = new_pkce()
	assert_error(redeem(store, code, other), "invalid_grant")
	assert_error(redeem(store, code, verifier), "invalid_grant")


def test_a_code_made_for_another_resource_is_refused_with_invalid_target():
	store = make_store()
	code, verifier, _ = get_code(store)
	assert_error(redeem(store, code, verifier, resource="https://x.example/y"), "invalid_target")
	code, verifier, _ = get_code(store)
	assert redeem(store, code, verifier, resource=RESOURCE).status == 200


def test_the_public_address_changing_after_authorization_refuses_the_code():
	store = make_store()
	code, verifier, _ = get_code(store)
	store.settings = type(store.settings)(True, "https://new.example.com")
	assert_error(redeem(store, code, verifier), "invalid_target")


def test_a_guessed_or_tampered_code_is_refused_without_burning_the_real_one():
	store = make_store()
	code, verifier, _ = get_code(store)
	ident = tokens.parse(code, tokens.CODE)
	tampered = code[:-1] + ("a" if code[-1] != "a" else "b")
	for bad in (
		tampered,
		"faa_cd_" + ident + "." + "a" * 43,
		"faa_cd_" + "0" * 32 + "." + "a" * 43,
		"garbage",
		"",
		None,
		"faa_at_" + ident + code[code.index(".") :],
	):
		assert_error(redeem(store, bad, verifier), "invalid_grant")
	assert redeem(store, code, verifier).status == 200


def test_a_user_disabled_before_the_exchange_gets_nothing():
	store = make_store()
	code, verifier, _ = get_code(store)
	store.disabled_users.add(USER)
	assert_error(redeem(store, code, verifier), "invalid_grant")
	assert not store.grants


def test_the_request_itself_is_validated_without_errors_escaping():
	store = make_store()
	cases = [
		(q_all({}), "invalid_request"),
		(q_all({"grant_type": "password", "client_id": CLIENT_ID}), "unsupported_grant_type"),
		(q_all({"grant_type": "client_credentials", "client_id": CLIENT_ID}), "unsupported_grant_type"),
		(q_all({"grant_type": "authorization_code"}), "invalid_request"),
		(q_all({"grant_type": "authorization_code", "client_id": "unknown"}), "invalid_request"),
		(q_all({"grant_type": "authorization_code", "client_id": "x" * 9999}), "invalid_request"),
		(
			{"grant_type": ["authorization_code", "refresh_token"], "client_id": [CLIENT_ID]},
			"invalid_request",
		),
		({"grant_type": ["authorization_code"], "client_id": [CLIENT_ID, CLIENT_ID]}, "invalid_request"),
		(q_all({"grant_type": "authorization_code", "client_id": CLIENT_ID}), "invalid_grant"),
		(None, "invalid_request"),
		("grant_type=authorization_code", "invalid_request"),
		({"grant_type": "authorization_code"}, "invalid_request"),
		({"grant_type": [5]}, "invalid_request"),
	]
	for form, error in cases:
		assert_error(oauth.token(form, store, NOW), error)


def test_the_token_endpoint_is_403_while_off():
	store = make_store()
	store.settings = type(store.settings)(False, BASE)
	assert oauth.token(q_all({"grant_type": "refresh_token"}), store, NOW).status == 403


# --- refresh ----------------------------------------------------------------------------------------------------


def test_refresh_rotates_both_tokens():
	store = make_store()
	first = connect(store)
	reply = oauth.token(refresh_form(first["refresh_token"]), store, NOW + 100)
	second = body(reply)
	assert (
		reply.status == 200
		and reply.headers["Cache-Control"] == "no-store"
		and reply.headers["Pragma"] == "no-cache"
	)
	assert (
		second["refresh_token"] != first["refresh_token"] and second["access_token"] != first["access_token"]
	)
	assert oauth.authenticate(second["access_token"], store, BASE, NOW + 100)
	assert oauth.authenticate(first["access_token"], store, BASE, NOW + 100) is None
	grant = store.grants[tokens.parse(first["access_token"], tokens.ACCESS)]
	assert grant["last_used"] == NOW + 100 and grant["refresh_expires"] == NOW + 30 * 86400


def test_the_old_refresh_token_is_refused_and_its_reuse_revokes_the_whole_grant():
	store = make_store()
	first = connect(store)
	second = body(oauth.token(refresh_form(first["refresh_token"]), store, NOW + 10))
	reuse = oauth.token(refresh_form(first["refresh_token"]), store, NOW + 20)
	assert_error(reuse, "invalid_grant")
	assert oauth.authenticate(second["access_token"], store, BASE, NOW + 20) is None
	assert_error(oauth.token(refresh_form(second["refresh_token"]), store, NOW + 30), "invalid_grant")


def test_a_token_two_generations_old_is_still_recognised_as_reuse():
	store = make_store()
	first = connect(store)
	second = body(oauth.token(refresh_form(first["refresh_token"]), store, NOW + 10))
	third = body(oauth.token(refresh_form(second["refresh_token"]), store, NOW + 20))
	assert_error(oauth.token(refresh_form(first["refresh_token"]), store, NOW + 30), "invalid_grant")
	assert oauth.authenticate(third["access_token"], store, BASE, NOW + 30) is None


def test_a_refresh_that_loses_a_race_is_treated_as_a_reuse():
	store = make_store()
	first = connect(store)
	ident = tokens.parse(first["refresh_token"], tokens.REFRESH)

	def other_request_wins():
		store.before_rotate = None
		winner = oauth.token(refresh_form(first["refresh_token"]), store, NOW + 5)
		assert winner.status == 200

	store.before_rotate = other_request_wins
	assert_error(oauth.token(refresh_form(first["refresh_token"]), store, NOW + 5), "invalid_grant")
	assert store.grants[ident]["revoked"]


def test_unknown_or_foreign_refresh_tokens_are_invalid_grant_not_errors():
	store = make_store()
	first = connect(store)
	for bad in (
		None,
		"",
		"garbage",
		first["access_token"],
		"faa_rt_" + "0" * 32 + "." + "a" * 43,
		first["refresh_token"][:-1] + "!",
	):
		assert_error(oauth.token(refresh_form(bad), store, NOW), "invalid_grant")
	assert oauth.token(refresh_form(first["refresh_token"]), store, NOW).status == 200


def test_a_refresh_token_belongs_to_its_client():
	store = make_store()
	store.add_admin_client("aac_other", "Other", ["https://assistant.example/callback"])
	first = connect(store)
	assert_error(
		oauth.token(refresh_form(first["refresh_token"], client_id="aac_other"), store, NOW), "invalid_grant"
	)
	assert_error(
		oauth.token(refresh_form(first["refresh_token"], client_id=None), store, NOW), "invalid_request"
	)
	assert oauth.token(refresh_form(first["refresh_token"]), store, NOW).status == 200


def test_refresh_lifetime_is_30_days_and_idle_timeout_7_days():
	store = make_store()
	first = connect(store)
	assert_error(
		oauth.token(refresh_form(first["refresh_token"]), store, NOW + 7 * 86400 + 1), "invalid_grant"
	)
	assert not oauth.authenticate(first["access_token"], store, BASE, NOW + 10)
	store = make_store()
	first = connect(store)
	assert oauth.token(refresh_form(first["refresh_token"]), store, NOW + 7 * 86400 - 1).status == 200
	store = make_store()
	token_response = connect(store)
	now = NOW
	for _ in range(5):  # a refresh every 6 days keeps it alive until the 30 day limit
		now += 6 * 86400
		token_response = body(oauth.token(refresh_form(token_response["refresh_token"]), store, now))
	assert_error(
		oauth.token(refresh_form(token_response["refresh_token"]), store, NOW + 31 * 86400), "invalid_grant"
	)


def test_a_disabled_user_cannot_refresh_and_the_grant_is_revoked():
	store = make_store()
	first = connect(store)
	store.disabled_users.add(USER)
	assert_error(oauth.token(refresh_form(first["refresh_token"]), store, NOW + 1), "invalid_grant")
	store.disabled_users.clear()  # re-enabling the user does not revive the tokens
	assert oauth.authenticate(first["access_token"], store, BASE, NOW + 1) is None
	assert_error(oauth.token(refresh_form(first["refresh_token"]), store, NOW + 2), "invalid_grant")


def test_the_resource_of_a_refresh_must_match_the_grant():
	store = make_store()
	first = connect(store)
	assert_error(
		oauth.token(refresh_form(first["refresh_token"], resource="https://x.example/y"), store, NOW),
		"invalid_target",
	)
	assert oauth.token(refresh_form(first["refresh_token"], resource=RESOURCE), store, NOW).status == 200


def test_a_client_removed_from_the_site_cannot_refresh_or_authenticate():
	store = make_store()
	first = connect(store)
	del store.admin_clients[CLIENT_ID]
	assert_error(oauth.token(refresh_form(first["refresh_token"]), store, NOW), "invalid_request")
	assert oauth.authenticate(first["access_token"], store, BASE, NOW) is None


def test_the_client_lookup_uses_the_stored_id_for_the_grant():
	store = make_store()
	code, verifier, _ = get_code(store, client_id=CLIENT_ID.upper().replace("AAC_", "aac_"))
	data = body(redeem(store, code, verifier, client_id=CLIENT_ID.upper().replace("AAC_", "aac_")))
	assert store.grants[tokens.parse(data["access_token"], tokens.ACCESS)]["client_id"] == CLIENT_ID
	assert oauth.token(refresh_form(data["refresh_token"]), store, NOW).status == 200


def test_a_pinned_entry_dropped_from_the_code_stops_working_at_once(monkeypatch):
	entry = {
		"name": "Known One",
		"client_id": "https://known.example/c.json",
		"redirect_uris": [REDIRECT],
		"loopback": False,
	}
	monkeypatch.setattr(clients.known_assistants, "KNOWN_ASSISTANTS", [entry])
	store = make_store()
	code, verifier, _ = get_code(store, client_id=entry["client_id"])
	data = body(oauth.token(token_form(code, verifier, client_id=entry["client_id"]), store, NOW))
	assert oauth.authenticate(data["access_token"], store, BASE, NOW)
	monkeypatch.setattr(clients.known_assistants, "KNOWN_ASSISTANTS", [])
	assert oauth.authenticate(data["access_token"], store, BASE, NOW) is None


# --- revoke -----------------------------------------------------------------------------------------------------


def test_revoke_ends_the_grant_with_any_of_its_tokens_and_needs_no_client_id():
	for field in ("access_token", "refresh_token"):
		store = make_store()
		data = connect(store)
		reply = oauth.revoke(q_all({"token": data[field]}), store)
		assert reply.status == 200 and body(reply) == {} and reply.headers["Cache-Control"] == "no-store"
		assert oauth.authenticate(data["access_token"], store, BASE, NOW) is None
		assert_error(oauth.token(refresh_form(data["refresh_token"]), store, NOW), "invalid_grant")


def test_revoke_with_a_used_refresh_token_also_ends_the_grant():
	store = make_store()
	first = connect(store)
	second = body(oauth.token(refresh_form(first["refresh_token"]), store, NOW + 1))
	oauth.revoke(q_all({"token": first["refresh_token"]}), store)
	assert oauth.authenticate(second["access_token"], store, BASE, NOW + 1) is None


def test_revoke_of_anything_else_answers_200_and_touches_nothing():
	store = make_store()
	data = connect(store)
	other = connect(store)
	for form in (
		q_all({"token": "garbage"}),
		q_all({}),
		None,
		{"token": ["a", "b"]},
		q_all({"token": data["access_token"][:-1] + "!"}),
		q_all({"token": "faa_at_" + "0" * 32 + "." + "a" * 43}),
	):
		assert oauth.revoke(form, store).status == 200
	assert oauth.authenticate(data["access_token"], store, BASE, NOW)
	assert oauth.authenticate(other["access_token"], store, BASE, NOW)
	oauth.revoke(q_all({"token": data["access_token"]}), store)
	assert oauth.authenticate(other["access_token"], store, BASE, NOW)


def test_revoke_needs_the_secret_not_only_the_id():
	store = make_store()
	data = connect(store)
	for field in ("access_token", "refresh_token"):
		token = data[field]
		forged = token.split(".")[0] + "." + "a" * 43
		oauth.revoke(q_all({"token": forged}), store)
		swapped = data["refresh_token" if field == "access_token" else "access_token"]
		oauth.revoke(q_all({"token": swapped.split(".")[0] + "." + token.split(".")[1]}), store)
	assert oauth.authenticate(data["access_token"], store, BASE, NOW)
	assert oauth.token(refresh_form(data["refresh_token"]), store, NOW).status == 200


def test_revoke_is_403_while_off():
	store = make_store()
	store.settings = type(store.settings)(False, BASE)
	assert oauth.revoke(q_all({"token": "x"}), store).status == 403


# --- the check of an access token --------------------------------------------------------------------------------


def test_an_access_token_is_valid_for_an_hour_on_this_resource_only():
	store = make_store()
	data = connect(store)
	token = data["access_token"]
	assert oauth.authenticate(token, store, BASE, NOW + 3599)["user"] == USER
	assert oauth.authenticate(token, store, BASE, NOW + 3601) is None
	assert oauth.authenticate(token, store, "https://other.example.com", NOW) is None


def test_authenticate_refuses_everything_that_is_not_a_valid_access_token():
	store = make_store()
	data = connect(store)
	token = data["access_token"]
	ident = tokens.parse(token, tokens.ACCESS)
	for bad in (
		data["refresh_token"],
		token + "x",
		token[:-1] + "!",
		"",
		None,
		5,
		"faa_at_" + "0" * 32 + "." + "a" * 43,
		token.replace(token.split(".")[1], "a" * 43),
	):
		assert oauth.authenticate(bad, store, BASE, NOW) is None
	store.disabled_users.add(USER)
	assert oauth.authenticate(token, store, BASE, NOW) is None
	store.disabled_users.clear()
	assert oauth.authenticate(token, store, BASE, NOW)
	store.grants[ident]["revoked"] = True
	assert oauth.authenticate(token, store, BASE, NOW) is None


def test_the_ttl_constants_are_the_decided_ones():
	assert (config.CODE_TTL, config.ACCESS_TTL, config.REFRESH_TTL, config.REFRESH_IDLE) == (
		60,
		3600,
		30 * 86400,
		7 * 86400,
	)


def test_the_list_of_used_refresh_hashes_stays_bounded_and_old_reuse_is_still_refused():
	store = make_store()
	first = connect(store)
	ident = tokens.parse(first["access_token"], tokens.ACCESS)
	current, now = first, NOW
	for _ in range(config.RETIRED_KEEP + 20):
		now += 60
		current = body(oauth.token(refresh_form(current["refresh_token"]), store, now))
	retired = store.grants[ident]["retired_refresh_hashes"]
	assert len(retired) == config.RETIRED_KEEP * config.RETIRED_ENTRY and retired.endswith("\n")
	assert tokens.digest(first["refresh_token"]) not in retired
	assert_error(oauth.token(refresh_form(first["refresh_token"]), store, now), "invalid_grant")
	assert oauth.authenticate(
		current["access_token"], store, BASE, now
	)  # too old to count as reuse, but never accepted
	recent = tokens.digest(
		body(oauth.token(refresh_form(current["refresh_token"]), store, now + 1))["refresh_token"]
	)
	assert recent not in retired


def test_the_most_recent_used_hashes_are_the_ones_kept():
	hashes = [tokens.digest(str(i)) for i in range(config.RETIRED_KEEP + 5)]
	kept = ""
	for value in hashes:
		kept = oauth.retire(kept, value)
	assert kept.split("\n")[:-1] == hashes[-config.RETIRED_KEEP :]
	assert oauth.retire(None, hashes[0]) == hashes[0] + "\n"


def test_the_consent_post_needs_a_session_csrf_token_and_no_authorization_header():
	assert oauth.consent_allowed(None, "token") and oauth.consent_allowed("", "token")
	assert not oauth.consent_allowed("Bearer x", "token")
	assert not oauth.consent_allowed(None, None) and not oauth.consent_allowed(None, "")
	assert not oauth.consent_allowed("Bearer x", None)
