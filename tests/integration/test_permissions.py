"""What an assistant sees is what Frappe lets the token's user see, through the real backend."""

from tests.integration.helpers import run_tool


def amounts(user, **extra):
	failed, data = run_tool(
		user, "list_documents", {"doctype": "Faa Order", "fields": ["amount"], "limit": 50, **extra}
	)
	assert not failed, data
	return sorted(int(row["amount"]) for row in data["rows"])


def test_a_user_permission_limits_the_rows_and_the_count():
	assert amounts("alice") == [101, 102]  # customer C1 only
	assert amounts("bob") == [101, 102, 103, 104]
	assert run_tool("alice", "count_documents", {"doctype": "Faa Order"})[1]["count"] == 2
	assert run_tool("bob", "count_documents", {"doctype": "Faa Order"})[1]["count"] == 4


def first_order(user, amount):
	rows = run_tool(
		user, "list_documents", {"doctype": "Faa Order", "fields": ["name", "amount"], "limit": 50}
	)[1]["rows"]
	return next(r["name"] for r in rows if int(r["amount"]) == amount)


def test_an_if_owner_rule_limits_a_reader_to_her_own_documents():
	assert amounts("olive") == [104]
	other = first_order("bob", 102)
	failed, message = run_tool("olive", "get_document", {"doctype": "Faa Order", "name": other})
	assert failed and message == "Not permitted"
	assert not run_tool("olive", "get_document", {"doctype": "Faa Order", "name": first_order("olive", 104)})[
		0
	]


def test_a_user_without_read_permission_sees_the_type_as_missing():
	for tool, arguments in (
		("get_doctype_schema", {"doctype": "Faa Order"}),
		("list_documents", {"doctype": "Faa Order"}),
		("count_documents", {"doctype": "Faa Order"}),
	):
		failed, message = run_tool("nobody", tool, arguments)
		assert failed and "not available" in message, tool
	assert run_tool("nobody", "search_doctypes", {"query": "Faa"})[1]["doctypes"] == []


def test_a_permlevel_field_is_for_the_roles_that_may_read_it():
	name = first_order("bob", 101)
	for user, sees in (("bob", False), ("mia", True)):
		schema = run_tool(user, "get_doctype_schema", {"doctype": "Faa Order"})[1]
		assert ("confidential" in [f["fieldname"] for f in schema["fields"]]) is sees, user
		document = run_tool(user, "get_document", {"doctype": "Faa Order", "name": name})[1]["document"]
		assert ("confidential" in document) is sees, user
	failed, message = run_tool("bob", "list_documents", {"doctype": "Faa Order", "fields": ["confidential"]})
	assert failed and "readable field" in message


def test_password_and_secret_named_fields_of_the_document_and_of_its_child_rows_never_come_back():
	name = first_order("mia", 101)
	for user in ("bob", "mia"):
		document = run_tool(user, "get_document", {"doctype": "Faa Order", "name": name})[1]["document"]
		assert "secret" not in document and "top-secret" not in str(document)
		assert "api_key" not in document and "API-KEY-VALUE" not in str(document)
		assert [row["item"] for row in document["items"]] == ["A", "B"]
		assert all("child_pw" not in row for row in document["items"]), document["items"]
		assert "child-secret" not in str(document)
	schema = run_tool("bob", "get_doctype_schema", {"doctype": "Faa Order"})[1]
	assert not {"secret", "api_key"} & {f["fieldname"] for f in schema["fields"]}
	for field in ("secret", "api_key"):
		failed, _ = run_tool("bob", "list_documents", {"doctype": "Faa Order", "fields": [field]})
		assert failed


def test_the_documents_of_other_types_follow_their_own_rules():
	failed, data = run_tool("alice", "list_documents", {"doctype": "Faa Customer", "fields": ["name"]})
	assert not failed and sorted(r["name"] for r in data["rows"]) == [
		"C1"
	]  # the user permission applies to the customer list too


def test_a_permlevel_field_of_a_child_row_is_for_the_roles_that_may_read_it():
	"""Frappe blanks it for a user without the permission level: the value must not come back, and a manager still sees it."""
	name = first_order("bob", 101)
	bob = run_tool("bob", "get_document", {"doctype": "Faa Order", "name": name})[1]["document"]
	assert "child-for-managers" not in str(bob) and "child_conf" not in bob["items"][0]
	mia = run_tool("mia", "get_document", {"doctype": "Faa Order", "name": name})[1]["document"]
	assert mia["items"][0]["child_conf"] == "child-for-managers"
