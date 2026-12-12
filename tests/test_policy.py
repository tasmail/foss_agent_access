import pytest

from foss_agent_access import policy

PLAN_DENYLIST = [
	"User",
	"Role",
	"Role Profile",
	"Has Role",
	"DocShare",
	"User Permission",
	"Server Script",
	"Client Script",
	"Custom Field",
	"Property Setter",
	"DocType",
	"Notification",
	"Email Account",
	"Email Queue",
	"Communication",
	"Comment",
	"File",
	"Access Log",
	"Activity Log",
	"Version",
	"Error Log",
	"System Settings",
	"Deleted Document",
	"Webhook",
	"Integration Request",
	"Prepared Report",
	"Report",
	"Data Import",
	"Token Cache",
	"Social Login Key",
	"Connected App",
	"DocPerm",
	"Custom DocPerm",
	"Customize Form",
	"Print Format",
	"Auto Repeat",
	"Email Template",
	"Email Group",
	"Newsletter",
	"Notification Log",
	"Scheduled Job Type",
	"Data Export",
]


def info(name="Sales Order", module="Selling", **extra):
	return {"name": name, "module": module, "issingle": False, "istable": False, **extra}


ADDED_AFTER_REVIEW = [
	"Console Log",
	"Route History",
	"Personal Data Deletion Request",
	"Personal Data Download Request",
	"Web Form",
	"Web Form Request",
]


def test_every_type_of_the_plan_denylist_is_closed():
	assert set(PLAN_DENYLIST) | set(ADDED_AFTER_REVIEW) == set(policy.DENYLIST)
	for name in PLAN_DENYLIST + ADDED_AFTER_REVIEW:
		assert policy.denial(info(name)), name


@pytest.mark.parametrize(
	"name", ["OAuth Client", "OAuth Bearer Token", "Agent Access Grant", "Agent Access Settings"]
)
def test_oauth_and_our_own_tables_are_closed_by_prefix(name):
	assert policy.denial(info(name))


@pytest.mark.parametrize("module", ["Core", "Integrations", "Email", "Custom"])
def test_the_system_modules_are_closed(module):
	assert policy.denial(info("Something", module))


def test_settings_child_tables_and_external_content_are_closed():
	assert policy.denial(info(issingle=True)) and policy.denial(info(istable=True))
	assert policy.denial(info("Issue", "Support")) and policy.denial(info("Lead", "CRM"))


def test_an_ordinary_business_type_is_open():
	assert policy.denial(info("Sales Order")) is None
	assert policy.denial(info("Item", "Stock")) is None
	assert policy.denial({"name": "Item"}) is None  # the module is optional


def test_lookalike_names_are_not_confused_with_the_denylist():
	assert policy.denial(info("Users")) is None and policy.denial(info("OAuthish Thing")) is None
	assert policy.denial(info("user")) is None  # names are case sensitive in Frappe


def test_secret_and_layout_fields_are_hidden():
	for fieldtype in (
		"Password",
		"Section Break",
		"Column Break",
		"Tab Break",
		"HTML",
		"Button",
		"Table",
		"Table MultiSelect",
	):
		assert fieldtype in policy.HIDDEN_FIELDTYPES
	assert "Data" not in policy.HIDDEN_FIELDTYPES and "Link" not in policy.HIDDEN_FIELDTYPES


RULES = (("Sales User", "Sales Order", True, False), ("Stock User", "Material Request", False, True))


def test_a_rule_opens_a_type_for_its_role_only():
	table = policy.Policy(frozenset({"Sales User"}), RULES)
	assert policy.allows(table, {"Sales User"}, "Sales Order", "read")
	assert not policy.allows(table, {"Sales User"}, "Sales Order", "draft")
	assert not policy.allows(table, {"Stock User"}, "Sales Order", "read")
	assert not policy.allows(table, {"Sales User"}, "Quotation", "read")
	assert not policy.allows(table, set(), "Sales Order", "read")
	assert not policy.allows(
		policy.Policy(), {"Sales User"}, "Sales Order", "read"
	)  # nothing is open by default


def test_a_draft_rule_includes_reading_and_a_read_rule_does_not_include_drafting():
	table = policy.Policy(frozenset(), RULES)
	assert policy.allows(table, {"Stock User"}, "Material Request", "draft")
	assert policy.allows(table, {"Stock User"}, "Material Request", "read")
	assert not policy.allows(table, {"Sales User"}, "Sales Order", "draft")


def test_any_of_the_users_roles_is_enough():
	table = policy.Policy(frozenset(), RULES)
	assert policy.allows(table, {"Guest", "Stock User", "Other"}, "Material Request", "draft")


def test_only_listed_roles_may_connect_and_never_the_administrator_user():
	table = policy.Policy(frozenset({"Sales User", "System Manager"}))
	assert policy.may_connect(table, "a@example.com", ["Sales User"])
	assert policy.may_connect(table, "a@example.com", ["System Manager"])  # only because it is listed
	assert not policy.may_connect(table, "a@example.com", ["Stock User"])
	assert not policy.may_connect(table, "Administrator", ["Sales User", "System Manager"])
	assert not policy.may_connect(
		policy.Policy(), "a@example.com", ["System Manager", "Sales User"]
	)  # empty list: nobody
	assert not policy.may_connect(table, "a@example.com", [])


def test_access_needs_the_scope_as_well_as_the_rule():
	table = policy.Policy(frozenset(), RULES)
	roles = frozenset({"Stock User", "Sales User"})
	both = policy.Access(table, roles, frozenset({"agent.read", "agent.draft"}))
	assert both.allows("Sales Order", "read") and both.allows("Material Request", "draft")
	read_only = policy.Access(table, roles, frozenset({"agent.read"}))
	assert read_only.allows("Sales Order", "read") and not read_only.allows("Material Request", "draft")
	assert read_only.allows("Material Request", "read")
	assert not policy.Access(table, roles, frozenset()).allows("Sales Order", "read")


def draftable(**extra):
	return {**info("Material Request", "Stock"), "is_submittable": True, **extra}


def test_only_open_submittable_types_without_external_effects_can_be_drafted():
	assert policy.draft_problem(draftable()) is None
	assert "submittable" in policy.draft_problem(draftable(is_submittable=False))
	assert "submittable" in policy.draft_problem({**info("Item"), "is_submittable": None})
	assert policy.draft_problem(draftable(name="User", is_submittable=True))
	for name in ("ToDo", "Communication", "Comment"):
		assert policy.draft_problem(draftable(name=name))
	assert policy.draft_problem(draftable(name="Issue", module="Support"))


def test_the_policy_table_is_checked_when_saved():
	infos = {
		"Sales Order": draftable(name="Sales Order", module="Selling"),
		"Item": {**info("Item", "Stock"), "is_submittable": False},
		"User": info("User", "Core"),
	}
	assert (
		policy.rule_problems([("A", "Sales Order", True, True), ("B", "Item", True, False)], infos.get) == []
	)
	problems = policy.rule_problems(
		[
			("A", "Sales Order", True, False),
			("A", "Sales Order", True, False),
			("A", "Item", True, True),
			("A", "User", True, False),
			("A", "Nope", True, False),
			("A", "Sales Order", False, False),
		],
		infos.get,
	)
	text = " | ".join(problems)
	assert "listed twice" in text and "cannot be drafted" in text and "User is closed" in text
	assert "Nope is not a document type" in text and "allows nothing" in text


def test_roles_everybody_has_cannot_gate_connecting_or_a_rule():
	assert policy.connect_role_problems(["Sales User", "System Manager"]) == []
	assert len(policy.connect_role_problems(["All", "Guest", "Desk User", "Sales User"])) == 3
	infos = {"Sales Order": draftable(name="Sales Order", module="Selling")}
	problems = policy.rule_problems(
		[("All", "Sales Order", True, False), ("Guest", "Sales Order", True, False)], infos.get
	)
	assert sum("held by every user" in p for p in problems) == 2


def test_a_draft_rule_is_refused_for_a_type_with_something_that_would_act_on_it():
	infos = {"Sales Order": draftable(name="Sales Order", module="Selling")}
	blockers = {"Sales Order": ["a notification", "a workflow"]}.get
	problems = policy.rule_problems([("A", "Sales Order", True, True)], infos.get, blockers)
	assert any("a notification, a workflow would act on it" in p for p in problems)
	assert (
		policy.rule_problems([("A", "Sales Order", True, False)], infos.get, blockers) == []
	)  # reading is fine
	assert policy.rule_problems([("A", "Sales Order", True, True)], infos.get, lambda doctype: []) == []
	assert policy.rule_problems([("A", "Sales Order", True, True)], infos.get) == []


def test_drafting_is_possible_only_when_a_draft_rule_applies_to_one_of_the_roles():
	table = policy.Policy(frozenset(), RULES)
	assert policy.can_draft(table, {"Stock User"}) and policy.can_draft(table, {"Stock User", "X"})
	assert not policy.can_draft(table, {"Sales User"}) and not policy.can_draft(table, set())
	assert not policy.can_draft(policy.Policy(), {"Stock User"})


def test_rules_of_several_roles_combine_as_a_union():
	table = policy.Policy(frozenset(), (("A", "Sales Order", True, False), ("B", "Sales Order", True, True)))
	assert policy.allows(table, {"A", "B"}, "Sales Order", "draft") and not policy.allows(
		table, {"A"}, "Sales Order", "draft"
	)


def test_files_and_secrets_are_never_set_by_a_draft():
	for fieldtype in (
		"Attach",
		"Attach Image",
		"Password",
		"Signature",
		"Section Break",
		"Table MultiSelect",
		"Image",
	):
		assert fieldtype in policy.NO_DRAFT_FIELDTYPES
	assert "Table" in policy.NO_DRAFT_FIELDTYPES and "Data" not in policy.NO_DRAFT_FIELDTYPES
