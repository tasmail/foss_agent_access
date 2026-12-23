"""Drafts and who may connect, on the bench: who may create, what a draft may set, links, blockers."""

import json

import frappe
import pytest

from foss_agent_access import mcp_protocol, oauth, tools
from foss_agent_access.frappe_backend import FrappeBackend
from foss_agent_access.store import FrappeStore
from tests.integration.helpers import PUBLIC, email, mcp_context, run_tool
from tests.integration.test_oauth import client, make_code, token_form  # noqa: F401 - the fixture is shared


def draft(user, values, **extra):
	return run_tool(user, "create_draft", {"doctype": "Faa Order", "values": values, **extra})


def order_count():
	return frappe.db.count("Faa Order")


def test_a_user_without_create_rights_cannot_make_a_draft():
	before = order_count()
	failed, message = draft("olive", {"customer": "C1", "amount": 1})
	assert (failed, message) == (True, "Not permitted")
	assert order_count() == before


def test_a_draft_is_docstatus_zero_owned_by_the_user_and_marked_as_the_assistants():
	failed, data = draft(
		"bob",
		{
			"customer": "C1",
			"amount": 7,
			"items": [{"item": "A", "qty": 2}],
			"docstatus": 1,
			"owner": email("mia"),
			"name": "HACK",
		},
	)
	assert not failed, data
	doc = frappe.get_doc("Faa Order", data["name"])
	assert doc.docstatus == 0 and doc.owner == email("bob") and doc.name != "HACK" and len(doc.items) == 1
	comments = frappe.get_all(
		"Comment", filters={"reference_doctype": "Faa Order", "reference_name": doc.name}, pluck="content"
	)
	assert any(
		"Prepared by an AI assistant (Integration Assistant) on behalf of bob@faa.test" in c for c in comments
	), comments


@pytest.mark.parametrize(
	"key",
	[
		"ro_total",
		"secret",
		"api_key",
		"confidential",
		"flags",
		"validate",
		"has_permission",
		"db_insert",
		"get_valid_dict",
		"parent_doc",
		"nope",
	],
)
def test_a_parent_field_that_is_read_only_secret_higher_level_or_not_a_field_is_refused(key):
	before = order_count()
	failed, message = draft("bob", {"customer": "C1", key: "v"})
	assert failed and "read-only" in message and order_count() == before


@pytest.mark.parametrize(
	"key",
	[
		"ro_calc",
		"child_pw",
		"att",
		"child_conf",
		"flags",
		"validate",
		"has_permission",
		"parent_doc",
		"db_insert",
		"get_valid_dict",
	],
)
def test_a_child_field_that_is_read_only_secret_a_file_higher_level_or_not_a_field_is_refused(key):
	before = order_count()
	failed, message = draft("bob", {"customer": "C1", "items": [{"item": "A", key: "x"}]})
	assert failed and "child row" in message and order_count() == before


def test_a_link_to_a_document_the_user_cannot_read_is_refused_with_one_answer_whether_it_exists_or_not():
	answers = set()
	for target in ("L1", "ZZZ"):
		failed, message = draft("bob", {"customer": "C1", "linked": target})
		assert failed
		answers.add(message)
	assert answers == {tools.LINK_ERROR}
	failed, message = draft("alice", {"customer": "C2"})  # C2 is outside alice's user permission
	assert failed and message == tools.LINK_ERROR
	assert not draft("alice", {"customer": "C1"})[0]


def test_a_dynamic_link_needs_read_access_to_the_named_document_only():
	assert not frappe.has_permission("DocType", "read", user=email("bob"))
	failed, data = draft("bob", {"customer": "C1", "party_type": "Faa Customer", "party": "C1"})
	assert not failed, data
	assert frappe.db.get_value("Faa Order", data["name"], ["party_type", "party"]) == ("Faa Customer", "C1")
	answers = set()
	for values in (
		{"party_type": "Faa Customer", "party": "ZZZ"},
		{"party_type": "Faa Secret", "party": "L1"},
		{"party_type": "Faa No Such Type", "party": "C1"},
		{"party": "C1"},
	):
		failed, message = draft("bob", {"customer": "C1", **values})
		assert failed, values
		answers.add(message)
	assert answers == {tools.LINK_ERROR}
	failed, message = draft("alice", {"customer": "C1", "party_type": "Faa Customer", "party": "C2"})
	assert failed and message == tools.LINK_ERROR  # C2 is outside alice's user permission


def test_a_dynamic_link_to_a_closed_type_is_refused_even_for_a_user_who_may_read_it():
	frappe.set_user("Administrator")

	def as_admin(party_type, party):
		values = {"customer": "C1", "party_type": party_type, "party": party}
		result = tools.run(FrappeBackend("x"), "create_draft", {"doctype": "Faa Order", "values": values})[0]
		return result["isError"], result["content"][0]["text"]

	assert not as_admin("Faa Customer", "C1")[0]
	for party_type, party in (("User", "Administrator"), ("System Settings", "System Settings")):
		assert as_admin(party_type, party) == (True, tools.LINK_ERROR), party_type


def test_a_name_equal_to_its_type_is_not_taken_as_an_existing_document():
	frappe.set_user("Administrator")
	backend = FrappeBackend()
	assert backend.links_readable([("Faa Customer", "C1")])
	for link in (("Faa No Such Type", "Faa No Such Type"), ("System Settings", "System Settings")):
		assert not backend.links_readable([link]), link


def test_no_secret_comes_in_through_fetch_from():
	failed, _ = draft("bob", {"customer": "C1", "linked": "L1"})
	assert failed
	assert not frappe.db.exists("Faa Order", {"linked": "L1"})


def test_every_failed_insert_gives_the_same_answer_and_writes_no_error_log():
	assert not draft("bob", {"customer": "C1", "code": "DUP-1"})[0]
	logs = frappe.db.count("Error Log")
	failed, duplicate = draft("bob", {"customer": "C1", "code": "DUP-1"})
	assert failed and duplicate.startswith("The draft could not be created")
	failed, other = draft("bob", {"customer": "C1", "code": "x" * 500})
	assert failed and other == duplicate
	assert frappe.db.count("Error Log") == logs


def make_notification():
	return frappe.get_doc(
		{
			"doctype": "Notification",
			"name": "Faa Test Notification",
			"document_type": "Faa Order",
			"event": "New",
			"channel": "System Notification",
			"subject": "New order",
			"message": "x",
			"enabled": 1,
			"recipients": [{"receiver_by_document_field": "owner"}],
		}
	).insert()


@pytest.mark.parametrize("event", ["New", "Save", "Method", "Custom"])
def test_a_notification_that_can_act_on_a_draft_is_a_blocker(event):
	notification = make_blocker(
		"Notification",
		{
			"name": f"Faa {event}",
			"document_type": "Faa Order",
			"event": event,
			"method": "after_insert",
			"channel": "System Notification",
			"subject": "x",
			"message": "x",
			"enabled": 1,
			"recipients": [{"receiver_by_document_field": "owner"}],
		},
	)
	assert FrappeBackend().draft_blockers("Faa Order") == ["a notification"]
	notification.delete()


def test_a_type_with_a_notification_is_refused_for_drafts():
	notification = make_notification()
	assert FrappeBackend().draft_blockers("Faa Order") == ["a notification"]
	failed, message = draft("bob", {"customer": "C1"})
	assert failed and "a notification" in message
	frappe.set_user("Administrator")
	notification.delete()
	assert FrappeBackend().draft_blockers("Faa Order") == []
	assert not draft("bob", {"customer": "C1"})[0]


def test_only_enabled_system_users_other_than_administrator_may_connect():
	store = FrappeStore()
	assert store.user_allowed(email("alice")) and store.user_allowed(email("mia"))
	assert frappe.db.get_value("User", email("nobody"), "user_type") == "Website User"
	assert not store.user_allowed(email("nobody"))
	assert not store.user_allowed("Administrator") and not store.user_allowed("Guest")


def test_through_the_protocol_a_user_reads_what_frappe_lets_them_read():
	frappe.set_user(email("bob"))
	store = FrappeStore()

	def call(name, arguments):
		body = json.dumps(
			{
				"jsonrpc": "2.0",
				"id": 1,
				"method": "tools/call",
				"params": {"name": name, "arguments": arguments},
			}
		).encode()
		request = mcp_protocol.McpRequest("POST", {"Accept": "*/*"}, body, "application/json")
		context = mcp_context("bob", store)
		return json.loads(mcp_protocol.serve(request, context).body)

	listed = call("list_documents", {"doctype": "Faa Order", "fields": ["amount"]})
	assert listed["result"]["isError"] is False
	for doctype in ("Faa Secret", "User", "Agent Access Grant"):  # no read permission, or the fixed denylist
		closed = call("list_documents", {"doctype": doctype})
		assert (
			closed["result"]["isError"] is True and "not available" in closed["result"]["content"][0]["text"]
		)


def test_disabling_the_user_ends_the_connection_at_the_next_call_and_refuses_the_refresh(client):  # noqa: F811
	store = FrappeStore()
	code, verifier = make_code(client)
	data = json.loads(oauth.token(token_form(client, code, verifier), store).body)
	frappe.db.commit()
	assert oauth.authenticate(data["access_token"], store, PUBLIC)
	frappe.db.set_value("User", email("alice"), "enabled", 0)
	frappe.db.commit()
	try:
		assert oauth.authenticate(data["access_token"], store, PUBLIC) is None
		form = {
			"grant_type": ["refresh_token"],
			"refresh_token": [data["refresh_token"]],
			"client_id": [client],
		}
		assert oauth.token(form, store).status == 400
	finally:
		frappe.db.set_value("User", email("alice"), "enabled", 1)
		frappe.db.commit()


def make_blocker(doctype, values):
	return frappe.get_doc({"doctype": doctype, **values}).insert()


def test_each_kind_of_blocker_is_found():
	frappe.set_user("Administrator")
	backend = FrappeBackend()
	assert backend.draft_blockers("Faa Order") == []
	if frappe.db.exists("DocType", "Energy Point Rule"):  # Frappe 16 has no energy points
		rule = make_blocker(
			"Energy Point Rule",
			{
				"rule_name": "Faa rule",
				"reference_doctype": "Faa Order",
				"for_doc_event": "New",
				"points": 1,
				"user_field": "owner",
				"enabled": 1,
			},
		)
		assert backend.draft_blockers("Faa Order") == ["an energy point rule"]
		rule.delete()
	tracker = make_blocker("Milestone Tracker", {"document_type": "Faa Order", "track_field": "customer"})
	assert backend.draft_blockers("Faa Order") == ["a milestone tracker"]
	tracker.delete()
	for event in ("Days Before", "Days After"):
		notification = make_blocker(
			"Notification",
			{
				"name": f"Faa {event}",
				"document_type": "Faa Order",
				"event": event,
				"date_changed": "due",
				"days_in_advance": 1,
				"channel": "System Notification",
				"subject": "Due",
				"message": "x",
				"enabled": 1,
				"recipients": [{"receiver_by_document_field": "owner"}],
			},
		)
		assert backend.draft_blockers("Faa Order") == ["a notification"], event
		notification.delete()
	harmless = [  # Frappe never runs these on inserting a draft
		make_blocker(
			"Notification",
			{
				"name": f"Faa {event}",
				"document_type": "Faa Order",
				"event": event,
				"value_changed": "amount",
				"channel": "System Notification",
				"subject": "Changed",
				"message": "x",
				"enabled": 1,
				"recipients": [{"receiver_by_document_field": "owner"}],
			},
		)
		for event in ("Value Change", "Submit", "Cancel")
	]
	assert backend.draft_blockers("Faa Order") == []
	logs = frappe.db.count("Notification Log")
	assert not draft("bob", {"customer": "C1", "amount": 5})[0]
	assert frappe.db.count("Notification Log") == logs
	frappe.set_user("Administrator")
	for notification in harmless:
		notification.delete()


def test_a_draft_that_fails_after_the_parent_row_was_written_leaves_nothing_behind(monkeypatch):
	def broken(self, *args, **kwargs):
		raise RuntimeError("fails after the insert")

	monkeypatch.setattr(frappe.model.document.Document, "add_comment", broken)
	before = order_count()
	failed, message = draft("bob", {"customer": "C1", "amount": 3})
	assert failed and message.startswith("The draft could not be created")
	assert order_count() == before


def test_a_value_that_does_not_parse_is_the_assistants_mistake_and_writes_no_error_log():
	logs = frappe.db.count("Error Log")
	failed, message = draft("bob", {"customer": "C1", "due": "not-a-date"})
	assert failed and message.startswith("The draft could not be created")
	new = frappe.get_all(
		"Error Log", fields=["method", "error"], order_by="creation desc", limit_page_length=3
	)
	assert frappe.db.count("Error Log") == logs, [(r.method, (r.error or "")[-300:]) for r in new]


def test_the_assistants_name_is_escaped_in_the_comment():
	failed, data = run_tool(
		"bob",
		"create_draft",
		{"doctype": "Faa Order", "values": {"customer": "C1"}},
		label='<img src="x" onerror="1">',
	)
	assert not failed
	content = " ".join(frappe.get_all("Comment", filters={"reference_name": data["name"]}, pluck="content"))
	assert "<img" not in content and "&lt;img" in content
