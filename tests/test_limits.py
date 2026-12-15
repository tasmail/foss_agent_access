import json

import pytest

from foss_agent_access import audit, config, limits, tools
from tests.fakes import FakeBackend, FakeStore, doctype, field
from tests.flow import NOW, USER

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
	return tools.run(backend, name, args)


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


def test_retry_after_rounds_up_so_that_waiting_it_out_always_reaches_the_next_minute():
	assert limits.Limited(59.7).retry_after == 60
	assert limits.Limited(0.2).retry_after == 1
