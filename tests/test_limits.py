import json

import pytest

from foss_agent_access import audit, config, limits, oauth, retention, tools
from tests.fakes import FakeBackend, FakeStore, doctype, field, open_access
from tests.flow import CLIENT_ID, NOW, USER, authorize_params, make_store, new_pkce, q, q_all

GRANT = {"name": "g1", "user": USER, "client_id": "aac_x"}


def test_the_minute_limit_counts_per_user_and_assistant_and_resets_with_the_minute():
	counter = FakeStore()
	for _ in range(config.CALLS_PER_MINUTE):
		limits.check_call(counter, GRANT, NOW)
	with pytest.raises(limits.Limited) as caught:
		limits.check_call(counter, GRANT, NOW)
	assert 1 <= caught.value.retry_after <= 60
	limits.check_call(counter, {**GRANT, "user": "b@example.com"}, NOW)  # another user is not limited
	limits.check_call(
		counter, {**GRANT, "client_id": "aac_y"}, NOW
	)  # nor the same user through another assistant
	limits.check_call(counter, GRANT, NOW + 60)  # nor the next minute


def test_the_daily_row_budget_is_per_grant_and_per_day():
	counter = FakeStore()
	assert limits.rows_left(counter, GRANT, NOW) == config.ROWS_PER_DAY
	limits.add_rows(counter, GRANT, 40, NOW)
	limits.add_rows(counter, GRANT, 0, NOW)
	assert limits.rows_left(counter, GRANT, NOW) == config.ROWS_PER_DAY - 40
	assert limits.rows_left(counter, {**GRANT, "name": "g2"}, NOW) == config.ROWS_PER_DAY
	assert limits.rows_left(counter, GRANT, NOW + 86400) == config.ROWS_PER_DAY


def test_a_guest_route_is_limited_per_address_and_for_the_site_each_with_the_real_wait():
	counter = FakeStore()
	for _ in range(config.GUEST_PER_IP_PER_MINUTE):
		assert limits.guest_wait(counter, "token", NOW + 45, "203.0.113.1") == 0
	assert limits.guest_wait(counter, "token", NOW + 45, "203.0.113.1") == 15  # seconds left of this minute
	assert (
		limits.guest_wait(counter, "token", NOW + 45, "203.0.113.2") == 0
	)  # another address is not locked out
	assert limits.guest_wait(counter, "authorize", NOW + 45, "203.0.113.1") == 0  # nor another route
	assert limits.guest_wait(counter, "token", NOW + 60, "203.0.113.1") == 0  # nor the next minute
	site = FakeStore()
	waits = [
		limits.guest_wait(site, "token", NOW, f"10.0.{i // 250}.{i % 250}")
		for i in range(config.GUEST_PER_MINUTE + 1)
	]
	assert not any(waits[:-1]) and waits[-1] == 60  # many addresses together reach the site-wide cap
	assert (
		limits.guest_wait(FakeStore(), "token", NOW, "") == 0
	)  # without an address only the site cap counts


def authorize_from(store, ip, now=NOW, **overrides):
	_, challenge = new_pkce()
	return oauth.begin_authorization(q_all(authorize_params(challenge, **overrides)), "Guest", store, now, ip)


def test_a_burst_of_valid_authorize_requests_from_one_address_gets_a_page_with_the_real_wait():
	store = make_store()
	replies = [
		authorize_from(store, "203.0.113.1", NOW + 40) for _ in range(config.GUEST_PER_IP_PER_MINUTE + 1)
	]
	assert not any(getattr(r, "status", 0) == 429 for r in replies[:-1])
	last = replies[-1]
	assert last.status == 429 and last.content_type == "text/html" and last.headers["Retry-After"] == "20"
	assert "Too many requests" in last.body and last.headers["Cache-Control"] == "no-store"
	assert (
		authorize_from(store, "203.0.113.2", NOW + 40).__class__ is oauth.NeedLogin
	)  # another address is fine
	assert authorize_from(store, "203.0.113.1", NOW + 60).__class__ is oauth.NeedLogin


def test_requests_that_fail_the_cheap_validation_do_not_use_up_the_allowance():
	store = make_store()
	for _ in range(200):
		assert authorize_from(store, "203.0.113.1", client_id="aac_unknown").status == 400
		assert authorize_from(store, "203.0.113.1", redirect_uri="https://evil.example/cb").status == 400
		assert (
			oauth.token(
				q(grant_type="authorization_code", client_id="aac_unknown"), store, NOW, "203.0.113.1"
			).status
			== 400
		)
		assert oauth.revoke(q(token="garbage"), store, "203.0.113.1").status == 200
	assert authorize_from(store, "203.0.113.1").__class__ is oauth.NeedLogin  # still allowed


def test_an_assistants_refresh_has_a_bucket_of_its_own_and_cannot_be_starved_by_other_token_requests():
	store = make_store()
	ip = "203.0.113.1"
	for _ in range(config.GUEST_PER_IP_PER_MINUTE):
		oauth.token(q(grant_type="authorization_code", client_id=CLIENT_ID, code="x"), store, NOW, ip)
	flooded = oauth.token(q(grant_type="authorization_code", client_id=CLIENT_ID, code="x"), store, NOW, ip)
	assert flooded.status == 429 and flooded.headers["Retry-After"] == "60"
	assert json.loads(flooded.body)["error"] == "temporarily_unavailable"
	shaped = "faa_rt_" + "0" * 32 + "." + "a" * 43
	refresh = oauth.token(
		q(grant_type="refresh_token", client_id=CLIENT_ID, refresh_token=shaped), store, NOW, ip
	)
	assert (
		refresh.status == 400 and json.loads(refresh.body)["error"] == "invalid_grant"
	)  # reached the grant check
	junk = oauth.token(
		q(grant_type="refresh_token", client_id=CLIENT_ID, refresh_token="junk"), store, NOW, ip
	)
	assert junk.status == 429  # a refresh that is not even shaped like a token shares the flooded bucket


def test_revoke_counts_only_well_formed_tokens():
	store = make_store()
	token = "faa_at_" + "0" * 32 + "." + "a" * 43
	replies = [
		oauth.revoke(q(token=token), store, "203.0.113.1") for _ in range(config.GUEST_PER_IP_PER_MINUTE + 1)
	]
	assert replies[-1].status == 429 and replies[-2].status == 200
	assert oauth.revoke(q(token="garbage"), store, "203.0.113.1").status == 200


def test_drafts_are_capped_per_grant_per_hour_and_a_request_key_is_used_once_until_released():
	counter = FakeStore()
	for _ in range(config.DRAFTS_PER_HOUR):
		limits.check_draft(counter, GRANT, NOW)
	with pytest.raises(limits.Limited):
		limits.check_draft(counter, GRANT, NOW)
	limits.check_draft(counter, {**GRANT, "name": "g2"}, NOW)
	limits.check_draft(counter, GRANT, NOW + 3600)
	assert limits.seen_key(counter, GRANT, "k1", NOW) is False
	assert limits.seen_key(counter, GRANT, "k1", NOW) is True
	assert limits.seen_key(counter, {**GRANT, "name": "g2"}, "k1", NOW) is False  # keys are per grant
	limits.release_key(counter, GRANT, "k2")
	assert limits.seen_key(counter, GRANT, "k2", NOW) is False
	counter.incr("x", 1, 1)
	assert limits.once_per_window(counter, "w", GRANT, NOW) and not limits.once_per_window(
		counter, "w", GRANT, NOW
	)
	assert limits.once_per_window(counter, "w", GRANT, NOW + 60)
	assert (
		max(counter.ttls.values()) <= 2 * 86400
		and counter.ttls[next(k for k in counter.ttls if k.startswith("draftkey"))] == config.DRAFT_KEY_TTL
	)


def test_a_log_row_has_the_facts_and_nothing_else():
	summary = {"document_type": "Sales Order", "record_name": None, "row_count": 3, "filter_fields": "status"}
	row = audit.entry(GRANT, "list_documents", summary, "ok", 10.0, 10.2345, "203.0.113.9" + "x" * 80)
	assert row == {
		"user": USER,
		"client_id": "aac_x",
		"tool": "list_documents",
		"result": "ok",
		"duration_ms": 234,
		"client_ip": ("203.0.113.9" + "x" * 80)[:45],
		**summary,
	}
	assert audit.entry(GRANT, "t", summary, "ok", 5.0, 4.0, None)["duration_ms"] == 0


ORDER = doctype("Sales Order", [field("status", "Select", in_list_view=1), field("customer", "Link")])
SECRET_VALUE = "very-secret-value-123"


def run(name, args, rows=None, docs=None):
	backend = FakeBackend([ORDER], rows={"Sales Order": rows or []}, docs=docs or {})
	return tools.run(backend, name, args, open_access("Sales Order"))


def test_the_summary_keeps_names_and_counts_never_values():
	rows = [{"name": f"SO-{i}", "status": "Open"} for i in range(3)]
	result, summary = run(
		"list_documents",
		{"doctype": "Sales Order", "filters": [["status", "=", SECRET_VALUE]], "fields": ["name", "status"]},
		rows,
	)
	assert not result["isError"] and summary == {
		"document_type": "Sales Order",
		"record_name": None,
		"row_count": 3,
		"filter_fields": "status",
	}
	assert SECRET_VALUE not in json.dumps(summary)
	_, summary = run(
		"list_documents", {"doctype": "Sales Order", "filters": {"status": SECRET_VALUE, "customer": "x"}}
	)
	assert summary["filter_fields"] == "status, customer" and SECRET_VALUE not in json.dumps(summary)
	result, summary = run(
		"get_document",
		{"doctype": "Sales Order", "name": "SO-1"},
		docs={("Sales Order", "SO-1"): {"name": "SO-1", "customer": "C"}},
	)
	assert (
		summary["record_name"] == "SO-1"
		and summary["row_count"] == 1
		and SECRET_VALUE not in json.dumps(summary)
	)


def test_the_summary_of_a_failed_or_odd_call_is_safe():
	result, summary = run("get_document", {"doctype": "User", "name": "x"})
	assert result["isError"] and summary == tools.EMPTY_SUMMARY  # nothing of what the assistant typed is kept
	for args in (None, [], "x", {"doctype": "<free text>", "filters": [["made up", "=", 1]]}):
		assert tools.summary("list_documents", args, None) == tools.EMPTY_SUMMARY
		assert tools.summary("list_documents", args, {}) == tools.EMPTY_SUMMARY
	assert (
		tools.summary("create_draft", {"doctype": "Sales Order"}, {"name": "SO-9"})["record_name"] == "SO-9"
	)
	capped = tools.summary(
		"x", {"filters": [[f"f{i}", "=", 1] for i in range(30)]}, {"doctype": "T", "rows": []}
	)
	assert len(capped["filter_fields"].split(", ")) == tools.MAX_FILTERS


def test_the_retention_is_a_sane_number_of_days_and_the_job_deletes_by_it(monkeypatch):
	assert retention.retention_days(30) == 30 and retention.retention_days("7") == 7
	for bad in (None, "", 0, -5, "abc", 10_000, 3.5e9, []):
		assert retention.retention_days(bad) == config.LOG_RETENTION_DAYS, bad
	import sys
	import types

	store = FakeStore()
	store.retention_days = 15
	module = types.ModuleType("foss_agent_access.store")
	module.FrappeStore = lambda: store
	monkeypatch.setitem(sys.modules, "foss_agent_access.store", module)
	retention.clean()
	assert store.deleted_before == 15
	store.retention_days = None
	retention.clean()
	assert store.deleted_before == 90


def test_the_retention_setting_is_checked_when_saved():
	for good in (None, "", 1, 90, "30", 3650):
		assert retention.setting_problem(good) is None, good
	for bad in (0, -1, 3651, 7000, "abc", "0", 1.5e9, []):
		assert retention.setting_problem(bad), bad


def test_the_site_wide_guest_bucket_is_per_route_and_the_counters_keep_their_expiry():
	counter = FakeStore()
	for i in range(config.GUEST_PER_MINUTE):
		limits.guest_wait(counter, "token", NOW, f"10.1.{i // 250}.{i % 250}")
	assert limits.guest_wait(counter, "token", NOW, "10.9.9.9") > 0  # the site is full for this route
	assert limits.guest_wait(counter, "authorize", NOW, "10.9.9.9") == 0  # not for another
	assert limits.guest_wait(counter, "refresh", NOW, "10.9.9.9") == 0
	limits.add_rows(counter, GRANT, 5, NOW)
	assert limits.rows_left(counter, GRANT, NOW) == config.ROWS_PER_DAY - 5
	rows_keys = [k for k in counter.ttls if k.startswith("rows:")]
	assert rows_keys and all(counter.ttls[k] == 2 * 86400 for k in rows_keys)
	site_keys = [k for k in counter.ttls if k.startswith("guest:token:") and k.count(":") == 2]
	assert site_keys and all(counter.ttls[k] == 120 for k in site_keys)
