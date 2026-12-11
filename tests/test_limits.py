import json

import pytest

from foss_agent_access import audit, config, limits, oauth, retention, tools
from tests.fakes import FakeBackend, FakeStore, doctype, field, open_access
from tests.flow import NOW, USER, authorize_params, make_store, new_pkce, q, q_all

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


def test_a_guest_route_is_limited_site_wide_per_route_and_minute():
	counter = FakeStore()
	assert not any(limits.guest_limited(counter, "token", NOW) for _ in range(config.GUEST_PER_MINUTE))
	assert limits.guest_limited(counter, "token", NOW)
	assert not limits.guest_limited(counter, "authorize", NOW)
	assert not limits.guest_limited(counter, "token", NOW + 60)


def test_a_burst_of_authorize_token_and_revoke_requests_is_refused_with_429():
	store = make_store()
	_, challenge = new_pkce()
	params = q_all(authorize_params(challenge))
	replies = [
		oauth.begin_authorization(params, "Guest", store, NOW) for _ in range(config.GUEST_PER_MINUTE + 1)
	]
	assert not any(getattr(r, "status", 0) == 429 for r in replies[:-1]) and replies[-1].status == 429
	assert replies[-1].headers["Retry-After"] == "60" and replies[-1].headers["Cache-Control"] == "no-store"
	assert json.loads(replies[-1].body)["error"] == "temporarily_unavailable"
	store = make_store()
	for _ in range(config.GUEST_PER_MINUTE):
		oauth.token(q(grant_type="x"), store, NOW)
	assert oauth.token(q(grant_type="x"), store, NOW).status == 429
	assert oauth.token(q(grant_type="x"), store, NOW + 60).status == 400
	store = make_store()
	import time

	real = time.time
	time.time = lambda: NOW
	try:
		for _ in range(config.GUEST_PER_MINUTE):
			oauth.revoke(q(token="x"), store)
		assert oauth.revoke(q(token="x"), store).status == 429
	finally:
		time.time = real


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
	assert result["isError"] and summary["row_count"] == 0 and summary["document_type"] == "User"
	for args in (
		None,
		[],
		"x",
		{"doctype": 5, "filters": 5},
		{"filters": [5, [], ["a"]]},
		{"doctype": "x" * 500},
	):
		out = tools.summary("list_documents", args, None)
		assert out["row_count"] == 0 and (out["document_type"] is None or len(out["document_type"]) <= 140)
	assert (
		tools.summary("create_draft", {"doctype": "Sales Order"}, {"name": "SO-9"})["record_name"] == "SO-9"
	)
	assert (
		len(
			tools.summary("x", {"filters": [[f"f{i}", "=", 1] for i in range(30)]}, None)[
				"filter_fields"
			].split(", ")
		)
		== tools.MAX_FILTERS
	)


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
