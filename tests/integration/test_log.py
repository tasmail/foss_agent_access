"""The counters, the activity log and its retention on the real cache and database."""

import json

import frappe
import pytest

from foss_agent_access import audit, mcp_protocol
from foss_agent_access.store import FrappeStore
from tests.integration.helpers import email, enable_module, mcp_context


def test_a_counter_in_the_cache_adds_subtracts_and_expires():
	store = FrappeStore()
	key = "itest:" + frappe.generate_hash(length=8)
	assert store.incr(key, 1, 100) == 1 and store.incr(key, 1, 100) == 2
	assert store.incr(key, 0, 100) == 2 and store.incr(key, -1, 100) == 1
	ttl = frappe.cache.ttl(frappe.cache.make_key("agent_access_limit:" + key))
	assert 0 < ttl <= 100


def row(user, tool="list_documents"):
	return audit.entry(
		{"user": user, "client_id": "aac_x"},
		tool,
		{"document_type": "Faa Order", "record_name": None, "row_count": 2, "filter_fields": "customer"},
		"ok",
		1.0,
		1.25,
		"203.0.113.9",
	)


def test_log_rows_are_stored_and_the_old_ones_are_deleted_in_batches():
	store = FrappeStore()
	for _ in range(3):
		store.add_log(row("alice@faa.test"))
	frappe.db.commit()
	names = frappe.get_all("Agent Access Log", pluck="name", order_by="creation asc", limit_page_length=2)
	frappe.db.sql(
		"update `tabAgent Access Log` set creation = date_sub(now(), interval 200 day) where name in %s",
		(tuple(names),),
	)
	frappe.db.commit()
	store.delete_logs_older_than(90)
	assert frappe.db.count("Agent Access Log") == 1
	frappe.db.sql("delete from `tabAgent Access Log`")
	frappe.db.commit()


def test_a_user_who_has_log_rows_can_be_deleted():
	user = frappe.get_doc(
		{"doctype": "User", "email": "gone@faa.test", "first_name": "Gone", "send_welcome_email": 0}
	).insert()
	FrappeStore().add_log(row("gone@faa.test"))
	frappe.delete_doc("User", user.name, force=True)
	assert frappe.db.count("Agent Access Log", {"user": "gone@faa.test"}) == 1  # the row stays, the user goes


def test_a_bad_retention_is_refused_when_the_settings_are_saved():
	enable_module()
	frappe.set_user("Administrator")
	for bad in (0, -5, 7000):
		settings = frappe.get_doc("Agent Access Settings")
		settings.log_retention_days = bad
		with pytest.raises(frappe.ValidationError):
			settings.save()
	settings = frappe.get_doc("Agent Access Settings")
	settings.log_retention_days = 30
	settings.save()


def test_a_tool_call_through_the_protocol_writes_one_log_row_with_no_arguments():
	enable_module()
	frappe.db.sql("delete from `tabAgent Access Log`")
	store = FrappeStore()
	frappe.set_user(email("bob"))
	body = json.dumps(
		{
			"jsonrpc": "2.0",
			"id": 1,
			"method": "tools/call",
			"params": {
				"name": "list_documents",
				"arguments": {
					"doctype": "Faa Order",
					"fields": ["amount"],
					"filters": [["code", "=", "SECRET-FILTER-VALUE"]],
				},
			},
		}
	).encode()
	context = mcp_context("bob", store, "agent.read")
	context.log = audit.safe_writer(store.add_log, store, lambda: None)
	context.ip = "203.0.113.9"
	reply = mcp_protocol.serve(
		mcp_protocol.McpRequest("POST", {"Accept": "*/*"}, body, "application/json"), context
	)
	assert json.loads(reply.body)["result"]["isError"] is False
	frappe.set_user("Administrator")
	rows = frappe.get_all("Agent Access Log", fields=["*"])
	assert len(rows) == 1 and rows[0].user == email("bob") and rows[0].tool == "list_documents"
	assert (
		rows[0].document_type == "Faa Order"
		and rows[0].filter_fields == "code"
		and rows[0].client_ip == "203.0.113.9"
	)
	assert "SECRET-FILTER-VALUE" not in json.dumps(rows, default=str)
	frappe.db.sql("delete from `tabAgent Access Log`")


def draft_call(store, user, values, key=None):
	arguments = {"doctype": "Faa Order", "values": values}
	if key:
		arguments["request_key"] = key
	body = json.dumps(
		{
			"jsonrpc": "2.0",
			"id": 1,
			"method": "tools/call",
			"params": {"name": "create_draft", "arguments": arguments},
		}
	).encode()
	context = mcp_context(user, store)
	reply = mcp_protocol.serve(
		mcp_protocol.McpRequest("POST", {"Accept": "*/*"}, body, "application/json"), context
	)
	return reply.status, json.loads(reply.body)


def test_a_request_key_makes_one_draft_per_connection_and_a_failed_draft_gives_it_back_and_the_hourly_cap_holds():
	from foss_agent_access import config

	enable_module()
	store = FrappeStore()
	frappe.set_user(email("bob"))
	key = "k-" + frappe.generate_hash(length=6)
	before = frappe.db.count("Faa Order")
	first = draft_call(store, "bob", {"customer": "C1"}, key)[1]["result"]
	second = draft_call(store, "bob", {"customer": "C1"}, key)[1]["result"]
	assert (
		first["isError"] is False
		and second["isError"] is True
		and "already made" in second["content"][0]["text"]
	)
	assert frappe.db.count("Faa Order") == before + 1
	other = "k-" + frappe.generate_hash(length=6)
	assert draft_call(store, "bob", {"nope": 1}, other)[1]["result"]["isError"] is True  # refused
	assert (
		draft_call(store, "bob", {"customer": "C1"}, other)[1]["result"]["isError"] is False
	)  # the key was given back
	statuses = []
	for _ in range(config.DRAFTS_PER_HOUR + 1):
		statuses.append(draft_call(store, "bob", {"customer": "C1"})[0])
	assert statuses[-1] == 429 and 429 not in statuses[:-1][:5]
