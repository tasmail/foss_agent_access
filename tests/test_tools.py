import json

import pytest

from foss_agent_access import tools
from tests.fakes import FakeBackend, doctype, field

ORDER = doctype(
	"Sales Order",
	[
		field("customer", "Link", options="Customer", in_list_view=1, reqd=1, writable=True),
		field("status", "Select", options="Draft\nOpen", in_list_view=1, writable=True),
		field("secret_note", "Password", writable=True),
		field("items", "Table", options="Sales Order Item", writable=True),
		field("section", "Section Break"),
		field("grand_total", "Currency"),
		field("notes", "Text", writable=True),
	],
	is_submittable=True,
	child_fields={
		"Sales Order Item": [
			{"fieldname": "item_code", "fieldtype": "Link", "options": "Item", "writable": True},
			{"fieldname": "qty", "fieldtype": "Int", "writable": True},
			{"fieldname": "child_pw", "fieldtype": "Password", "writable": True},
			{"fieldname": "ro_calc", "fieldtype": "Data", "writable": False},
			{"fieldname": "att", "fieldtype": "Attach", "writable": True},
		]
	},
)
ROWS = [
	{
		"name": f"SO-{i}",
		"customer": "C",
		"status": "Open",
		"grand_total": i,
		"secret_note": "x",
		"notes": "n" * 20_000,
	}
	for i in range(60)
]


def backend(**extra):
	users = doctype("User", [field("email")], module="Core")
	issue = doctype("Issue", [field("subject")], module="Support")
	return FakeBackend(
		[ORDER, users, issue],
		rows={"Sales Order": ROWS},
		docs={
			("Sales Order", "SO-1"): {
				"name": "SO-1",
				"customer": "C",
				"secret_note": "*****",
				"__onload": {"x": 1},
				"items": [{"item_code": "y" * 20_000, "__x": 1, "child_conf": None}],
				"notes": "z" * 20_000,
			}
		},
		**extra,
	)


def call(b, name, arguments):
	return tools.run(b, name, arguments)[0]


def run(name, arguments, b=None):
	b = b or backend()
	result = call(b, name, arguments)
	text = result["content"][0]["text"]
	return result["isError"], (text if result["isError"] else json.loads(text)), b


def error_of(name, arguments):
	failed, message, _ = run(name, arguments)
	assert failed, message
	return message


def test_the_draft_tool_is_always_listed_last():
	listed = tools.definitions()
	assert [d["name"] for d in listed][-1] == "create_draft"
	assert listed[-1]["annotations"]["readOnlyHint"] is False and "never" not in listed[-1]["description"][:3]


def test_the_definitions_are_read_only_and_mark_the_data_untrusted():
	definitions = tools.definitions()[:-1]
	assert [d["name"] for d in definitions] == [
		"search_doctypes",
		"get_doctype_schema",
		"list_documents",
		"get_document",
		"count_documents",
	]
	for definition in definitions:
		assert "untrusted" in definition["description"].lower()
		assert definition["annotations"]["readOnlyHint"] is True
		assert (
			definition["inputSchema"]["type"] == "object"
			and definition["inputSchema"]["additionalProperties"] is False
		)


def test_search_finds_only_open_types_and_never_a_closed_one():
	failed, data, _ = run("search_doctypes", {})
	assert not failed and [d["name"] for d in data["doctypes"]] == ["Issue", "Sales Order"]
	assert run("search_doctypes", {"query": "sales"})[1]["doctypes"][0]["name"] == "Sales Order"
	assert run("search_doctypes", {"query": "user"})[1]["doctypes"] == []
	assert run("search_doctypes", {"limit": 1})[1]["has_more"] is True


def test_the_schema_lists_readable_data_fields_only():
	failed, data, _ = run("get_doctype_schema", {"doctype": "Sales Order"})
	names = [f["fieldname"] for f in data["fields"]]
	assert not failed and names == ["customer", "status", "grand_total", "notes"]
	assert data["fields"][0] == {
		"fieldname": "customer",
		"label": "Customer",
		"fieldtype": "Link",
		"options": "Customer",
		"reqd": 1,
	}


@pytest.mark.parametrize("doctype_name", ["User", "Nope", "sales order", "Communication"])
def test_a_closed_missing_or_unreadable_type_gives_the_same_answer(doctype_name):
	messages = {
		error_of(tool, {"doctype": doctype_name, **extra})
		for tool, extra in (
			("get_doctype_schema", {}),
			("list_documents", {}),
			("count_documents", {}),
			("get_document", {"name": "x"}),
		)
	}
	assert messages == {tools.NOT_FOUND}


def test_listing_returns_rows_with_the_default_fields_and_no_secrets():
	failed, data, b = run("list_documents", {"doctype": "Sales Order"})
	assert (
		not failed
		and len(data["rows"]) == 20
		and data["has_more"] is True
		and data["note"] == tools.UNTRUSTED
	)
	assert b.calls[0][1] == ["name", "customer", "status"] and b.calls[0][4] == 21
	assert all("secret_note" not in row for row in data["rows"])
	failed, data, b = run("list_documents", {"doctype": "Sales Order", "fields": ["name", "secret_note"]})
	assert failed and "readable field" in data and not b.calls


def test_listing_caps_rows_start_and_size():
	assert (
		run("list_documents", {"doctype": "Sales Order", "limit": 50, "fields": ["name"]})[1][
			"rows"
		].__len__()
		== 50
	)
	for limit in (0, 51, -1, "5", 1.5, True, None):
		assert "limit" in error_of("list_documents", {"doctype": "Sales Order", "limit": limit})
	for start in (-1, 100_001, "0"):
		assert "start" in error_of("list_documents", {"doctype": "Sales Order", "start": start})
	data = run("list_documents", {"doctype": "Sales Order", "limit": 50, "fields": ["name", "notes"]})[1]
	assert data["has_more"] is True and len(json.dumps(data)) <= tools.MAX_RESULT_BYTES + 2000
	assert all(len(row["notes"]) <= tools.MAX_STRING_VALUE + 20 for row in data["rows"])


def test_filters_accept_known_fields_and_fixed_operators_only():
	good = [
		["status", "=", "Open"],
		["grand_total", ">=", 5],
		["customer", "in", ["A", "B"]],
		["name", "like", "SO-%"],
	]
	failed, _, b = run("list_documents", {"doctype": "Sales Order", "filters": good})
	assert not failed and b.calls[0][2] == good
	assert run("list_documents", {"doctype": "Sales Order", "filters": {"status": "Open"}})[2].calls[0][
		2
	] == [["status", "=", "Open"]]
	for bad in (
		[["secret_note", "=", "x"]],
		[["items", "=", "x"]],
		[["status", "; drop table", "x"]],
		[["status", "=", {"a": 1}]],
		[["status", "=", ["a"]]],
		[["status", "in", "a"]],
		[["status", "in", []]],
		[["status", "in", ["a"] * 101]],
		[["status", "="]],
		[["status", "=", "x" * 201]],
		[["status = 1 or 1", "=", 1]],
		[["status", "=", "x"]] * 11,
		"status = 'Open'",
		5,
		[["", "=", 1]],
	):
		failed, _, b = run("list_documents", {"doctype": "Sales Order", "filters": bad})
		assert failed and not b.calls, bad


def test_order_by_is_a_readable_field_and_a_direction():
	assert run("list_documents", {"doctype": "Sales Order"})[2].calls[0][3] == "modified desc"
	assert (
		run("list_documents", {"doctype": "Sales Order", "order_by": "grand_total DESC"})[2].calls[0][3]
		== "grand_total desc"
	)
	assert run("list_documents", {"doctype": "Sales Order", "order_by": "name"})[2].calls[0][3] == "name asc"
	for bad in (
		"secret_note",
		"grand_total; select 1",
		"grand_total up",
		"grand_total asc, name",
		"",
		5,
		"(select 1)",
	):
		assert error_of("list_documents", {"doctype": "Sales Order", "order_by": bad})


def test_unknown_and_malformed_arguments_are_refused():
	for name, arguments in (
		("list_documents", {"doctype": "Sales Order", "group_by": "x"}),
		("list_documents", {}),
		("list_documents", {"doctype": ""}),
		("list_documents", {"doctype": 5}),
		("list_documents", {"doctype": "S" * 201}),
		("list_documents", ["Sales Order"]),
		("get_document", {"doctype": "Sales Order"}),
		("get_document", {"doctype": "Sales Order", "name": "x" * 141}),
		("get_document", {"doctype": "Sales Order", "name": ["a"]}),
		("search_doctypes", {"query": "x" * 201}),
		("count_documents", {"doctype": "Sales Order", "fields": ["name"]}),
	):
		assert error_of(name, arguments), (name, arguments)
	assert run("search_doctypes", None)[0] is False


def test_counting_is_capped_and_goes_through_the_permission_aware_list():
	failed, data, b = run("count_documents", {"doctype": "Sales Order", "filters": [["status", "=", "Open"]]})
	assert not failed and data["count"] == 60 and data["at_least"] is False
	assert b.calls[0][1] == ["name"] and b.calls[0][4] == tools.COUNT_CAP + 1


def test_a_document_comes_without_secrets_internal_keys_or_long_texts():
	failed, data, _ = run("get_document", {"doctype": "Sales Order", "name": "SO-1"})
	assert not failed and data["note"] == tools.UNTRUSTED
	document = data["document"]
	assert "secret_note" not in document and "__onload" not in document
	assert len(document["notes"]) <= tools.MAX_STRING_VALUE + 20 and document["notes"].endswith("[truncated]")
	assert (
		"__x" not in document["items"][0]
		and len(document["items"][0]["item_code"]) <= tools.MAX_STRING_VALUE + 20
	)


def test_a_huge_document_is_refused_not_returned():
	rows = [{"item_code": "x" * 9000, "qty": i} for i in range(40)]
	b = FakeBackend([ORDER], docs={("Sales Order", "BIG"): {"name": "BIG", "items": rows}})
	failed, message, _ = run("get_document", {"doctype": "Sales Order", "name": "BIG"}, b)
	assert failed and "too large" in message


def test_a_table_of_an_unknown_child_type_returns_no_fields_at_all():
	other = doctype("Other", [field("rows", "Table", options="Unlisted Item")])
	row = {"name": "r1", "idx": 1, "secret": "x", "ok": 1}
	b = FakeBackend([other], docs={("Other", "C"): {"name": "C", "rows": [row]}})
	document = run("get_document", {"doctype": "Other", "name": "C"}, b)[1]["document"]
	assert document["rows"] == [{"name": "r1", "idx": 1}]  # fail closed: only the bookkeeping keys


def test_a_child_field_the_user_may_not_read_is_not_named_even_as_null_and_a_table_multiselect_is_kept():
	rows = [
		{
			"item_code": "A",
			"qty": 1,
			"child_conf": None,
			"child_pw": "***",
			"ro": "x",
			"__y": 1,
			"parent": "C",
		}
	]
	multi = doctype(
		"Multi",
		[field("tags", "Table MultiSelect", options="Tag Link")],
		child_fields={"Tag Link": [{"fieldname": "tag", "fieldtype": "Link"}]},
	)
	docs = {
		("Sales Order", "C"): {"name": "C", "items": rows},
		("Multi", "M"): {"name": "M", "tags": [{"tag": "t", "x": 1}]},
	}
	b = FakeBackend([ORDER, multi], docs=docs)
	document = run("get_document", {"doctype": "Sales Order", "name": "C"}, b)[1]["document"]
	assert document["items"] == [{"item_code": "A", "qty": 1, "parent": "C"}]
	assert "child_conf" not in document["items"][0]
	tags = run("get_document", {"doctype": "Multi", "name": "M"}, b)[1]["document"]
	assert tags["tags"] == [{"tag": "t"}]


def test_the_first_row_is_always_returned_even_when_alone_it_is_too_big_and_the_next_start_is_given():
	fields = ["name", "owner", "creation", "modified", "modified_by", "customer", "status", "notes"]
	big = "\U0001f600" * 10_000  # 4 bytes each: seven such fields are about 280 KB
	huge = {f: big for f in fields} | {"name": "SO-0"}
	rows = [huge, huge | {"name": "SO-1"}]
	b = FakeBackend([ORDER], rows={"Sales Order": rows})
	failed, data, _ = run("list_documents", {"doctype": "Sales Order", "fields": fields, "limit": 2}, b)
	assert not failed and len(data["rows"]) == 1 and data["rows"][0]["name"] == "SO-0"
	assert data["has_more"] is True and data["next_start"] == 1
	assert data["rows"][0]["customer"].endswith("[truncated]")
	assert len(json.dumps(data, ensure_ascii=False).encode()) <= tools.MAX_RESULT_BYTES + 1000


def test_the_next_start_is_given_only_when_there_is_more():
	data = run("list_documents", {"doctype": "Sales Order", "limit": 5, "fields": ["name"]})[1]
	assert data["has_more"] is True and data["next_start"] == 5
	short = run("list_documents", {"doctype": "Sales Order", "limit": 50, "start": 55, "fields": ["name"]})[1]
	assert short["has_more"] is False and "next_start" not in short


def test_a_field_the_user_may_not_read_is_not_named_even_as_null():
	doc = {
		"name": "C",
		"customer": "X",
		"confidential": None,
		"secret_note": "*****",
		"unknown_field": 1,
		"docstatus": 0,
		"idx": 0,
		"doctype": "Sales Order",
	}
	b = FakeBackend([ORDER], docs={("Sales Order", "C"): doc})
	document = run("get_document", {"doctype": "Sales Order", "name": "C"}, b)[1]["document"]
	assert document == {"name": "C", "customer": "X", "docstatus": 0, "idx": 0, "doctype": "Sales Order"}


def draft(arguments, b=None):
	b = b or backend()
	result = call(b, "create_draft", arguments)
	text = result["content"][0]["text"]
	return result["isError"], (text if result["isError"] else json.loads(text)), b


GOOD = {"doctype": "Sales Order", "values": {"customer": "C", "status": "Open", "notes": "hi"}}


def test_a_draft_is_created_through_the_backend_and_is_always_docstatus_zero():
	failed, data, b = draft(GOOD)
	assert not failed and data == {
		"doctype": "Sales Order",
		"name": "Sales Order-0001",
		"docstatus": 0,
		"note": data["note"],
	}
	assert b.calls[-1] == ("create_draft", "Sales Order", {"customer": "C", "status": "Open", "notes": "hi"})
	assert "check and post" in data["note"]


def test_protected_keys_are_ignored_not_passed_on():
	values = {
		"customer": "C",
		"docstatus": 1,
		"owner": "x@example.com",
		"name": "FIXED",
		"naming_series": "X-.#",
		"amended_from": "Y",
	}
	failed, _, b = draft({"doctype": "Sales Order", "values": values})
	assert not failed and b.calls[-1][2] == {"customer": "C"}
	failed, message, _ = draft({"doctype": "Sales Order", "values": {"docstatus": 1}})
	assert failed and "empty" in message


def test_child_rows_are_cleaned_and_capped():
	row = {"item_code": "A", "qty": 2, "docstatus": 1, "parent": "x", "idx": 9, "name": "n"}
	failed, _, b = draft({"doctype": "Sales Order", "values": {"customer": "C", "items": [row]}})
	assert not failed and b.calls[-1][2]["items"] == [{"item_code": "A", "qty": 2}]
	for bad in (
		[row] * 101,
		"x",
		{"a": 1},
		[5],
		[{"_x": 1}],
		[{"a": {"b": 1}}],
		[{f"f{i}": 1 for i in range(51)}],
		[{"a": "x" * 10_001}],
	):
		failed, _, b = draft({"doctype": "Sales Order", "values": {"items": bad}})
		assert failed and not [c for c in b.calls if c[0] == "create_draft"], bad


def test_only_writable_known_fields_and_plain_values_are_accepted():
	for values in (
		{"secret_note": "x"},
		{"grand_total": 5},
		{"flags": "v"},
		{"validate": "v"},
		{"section": 1},
		{"nope": 1},
		{"customer": {"a": 1}},
		{"customer": ["a"]},
		{"customer": "x" * 10_001},
		{"__x": 1},
		{"_x": 1},
		[],
		"x",
		None,
	):
		failed, _, b = draft({"doctype": "Sales Order", "values": values})
		assert failed and not [c for c in b.calls if c[0] == "create_draft"], values


def test_a_draft_needs_a_readable_open_submittable_type():
	failed, message, b = draft({**GOOD, "doctype": "User"})
	assert failed and message == tools.NOT_FOUND and not [c for c in b.calls if c[0] == "create_draft"]
	plain = doctype("Item", [field("item_name", writable=True)], is_submittable=False)
	b = FakeBackend([plain])
	result = call(b, "create_draft", {"doctype": "Item", "values": {"item_name": "x"}})
	assert result["isError"] and "submittable" in result["content"][0]["text"]
	todo = doctype("ToDo", [field("description", writable=True)], is_submittable=True)
	result = call(
		FakeBackend([todo]),
		"create_draft",
		{"doctype": "ToDo", "values": {"description": "x"}},
	)
	assert result["isError"] and "external effects" in result["content"][0]["text"]


def test_a_type_that_triggers_other_actions_is_refused_at_call_time():
	b = backend(blockers={"Sales Order": ["a notification", "a workflow"]})
	failed, message, b = draft(GOOD, b)
	assert (
		failed
		and "a notification, a workflow" in message
		and not [c for c in b.calls if c[0] == "create_draft"]
	)
	assert ("draft_blockers", "Sales Order") in b.calls


def test_a_draft_over_the_size_cap_is_refused():
	row = {"item_code": "x" * 10_000}
	failed, message, b = draft({"doctype": "Sales Order", "values": {"items": [row] * 8}})
	assert failed and "too large" in message and not [c for c in b.calls if c[0] == "create_draft"]
	assert not draft({"doctype": "Sales Order", "values": {"items": [row] * 5}})[0]


def test_a_child_row_may_only_set_the_writable_fields_of_its_own_type():
	good = {"item_code": "A", "qty": 2}
	failed, _, b = draft({"doctype": "Sales Order", "values": {"customer": "C", "items": [good]}})
	assert not failed and b.calls[-1][2]["items"] == [good]
	for key in (
		"ro_calc",
		"child_pw",
		"att",
		"conf",
		"flags",
		"validate",
		"has_permission",
		"parent_doc",
		"db_insert",
		"get_valid_dict",
		"__x",
		"_x",
		"unknown",
	):
		failed, message, b = draft(
			{"doctype": "Sales Order", "values": {"customer": "C", "items": [{"item_code": "A", key: "v"}]}}
		)
		assert failed and "child row" in message and not [c for c in b.calls if c[0] == "create_draft"], key


def test_every_link_value_of_the_parent_and_of_the_child_rows_is_checked_for_read_access_together():
	failed, _, b = draft(
		{
			"doctype": "Sales Order",
			"values": {"customer": "C1", "items": [{"item_code": "I1"}, {"item_code": "I2"}]},
		}
	)
	assert not failed
	assert ("links_readable", (("Item", "I1"), ("Item", "I2"), ("Customer", "C1"))) in b.calls
	other = backend()
	other.unreadable = {("Item", "I2")}
	failed, message, other = draft(
		{
			"doctype": "Sales Order",
			"values": {"customer": "C1", "items": [{"item_code": "I1"}, {"item_code": "I2"}]},
		},
		other,
	)
	assert failed and message == tools.LINK_ERROR and not [c for c in other.calls if c[0] == "create_draft"]


def test_an_unreadable_link_and_a_bad_link_value_give_the_one_uniform_answer():
	b = backend()
	b.unreadable = {("Customer", "SECRET")}  # the real backend answers the same for a missing document
	failed, message, _ = draft({"doctype": "Sales Order", "values": {"customer": "SECRET"}}, b)
	assert failed and message == tools.LINK_ERROR
	for bad in (5, ["a"], {"a": 1}):
		failed, message, _ = draft({"doctype": "Sales Order", "values": {"customer": bad}})
		assert failed
	failed, _, b = draft({"doctype": "Sales Order", "values": {"customer": ""}})
	assert not failed and not [c for c in b.calls if c[0] == "links_readable"]  # an empty link is not a link


DYN = doctype(
	"Dyn",
	[
		field("ref_type", "Link", options="DocType", writable=True),
		field("ref", "Dynamic Link", options="ref_type", writable=True),
		field("rows", "Table", options="Dyn Row", writable=True),
	],
	is_submittable=True,
	child_fields={
		"Dyn Row": [
			{"fieldname": "row_type", "fieldtype": "Link", "options": "DocType", "writable": True},
			{"fieldname": "row_ref", "fieldtype": "Dynamic Link", "options": "row_type", "writable": True},
		]
	},
)


def dyn_backend():
	closed = [
		doctype("User", [field("email")], module="Core"),
		doctype("Settings", [], issingle=True),
		doctype("Agent Access Grant", []),
	]
	return FakeBackend([DYN, doctype("Customer", [field("title")]), *closed])


def test_a_dynamic_link_checks_only_the_named_document_not_the_type_selector():
	b = dyn_backend()
	result = call(b, "create_draft", {"doctype": "Dyn", "values": {"ref_type": "Customer", "ref": "C1"}})
	assert not result["isError"]
	assert ("links_readable", (("Customer", "C1"),)) in b.calls  # never ("DocType", "Customer")
	b.unreadable = {("Customer", "SECRET")}  # the real backend answers the same for a missing document
	for values in (
		{"ref": "C1"},
		{"ref_type": "Customer", "ref": "SECRET"},
		{"ref_type": "Nope", "ref": "C1"},
		{"ref_type": 5, "ref": "C1"},
	):
		result = call(b, "create_draft", {"doctype": "Dyn", "values": values})
		assert result["isError"] and result["content"][0]["text"] == tools.LINK_ERROR, values
	b.calls.clear()
	assert not call(b, "create_draft", {"doctype": "Dyn", "values": {"ref_type": "Customer"}})["isError"]
	assert not [
		c for c in b.calls if c[0] == "links_readable"
	]  # a type selector alone is not a document link


def test_a_dynamic_link_to_a_type_the_read_tools_close_is_refused_with_the_same_answer():
	for closed in ("User", "Settings", "Agent Access Grant"):
		b = dyn_backend()
		result = call(b, "create_draft", {"doctype": "Dyn", "values": {"ref_type": closed, "ref": closed}})
		assert result["isError"] and result["content"][0]["text"] == tools.LINK_ERROR, closed
		assert not [c for c in b.calls if c[0] in ("links_readable", "create_draft")]


def test_a_dynamic_link_in_a_child_row_is_checked_like_one_in_the_parent():
	b = dyn_backend()
	rows = [{"row_type": "Customer", "row_ref": "C1"}, {"row_type": "Customer", "row_ref": "C2"}]
	result = call(b, "create_draft", {"doctype": "Dyn", "values": {"rows": rows}})
	assert not result["isError"]
	assert ("links_readable", (("Customer", "C1"), ("Customer", "C2"))) in b.calls
	for row in (
		{"row_ref": "C1"},
		{"row_type": "User", "row_ref": "x"},
		{"row_type": "Customer", "row_ref": "SECRET"},
	):
		b = dyn_backend()
		b.unreadable = {("Customer", "SECRET")}
		result = call(b, "create_draft", {"doctype": "Dyn", "values": {"rows": [row]}})
		assert result["isError"] and result["content"][0]["text"] == tools.LINK_ERROR, row
		assert not [c for c in b.calls if c[0] == "create_draft"]
