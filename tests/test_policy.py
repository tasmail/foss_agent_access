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


def test_settings_and_child_tables_are_closed_and_ordinary_types_are_open():
	assert policy.denial(info("Selling Settings", issingle=True))
	assert policy.denial(info("Sales Order Item", istable=True))
	assert policy.denial(info("Issue", "Support")) is None and policy.denial(info()) is None


@pytest.mark.parametrize(
	("fieldname", "fieldtype", "hidden"),
	[
		("api_key", "Data", True),
		("Client_Secret", "Data", True),
		("access_token", "Data", True),
		("smtp_password", "Data", True),
		("private_key", "Small Text", True),
		("consumer_key", "Data", True),
		("access_key", "Data", True),
		("encryption_key", "Data", True),
		("privatekey", "Data", True),
		("auth_key", "Data", True),
		("appkey", "Data", True),
		("credentials", "Small Text", True),
		("key_account", "Link", False),
		("pin", "Password", True),
		("section", "Section Break", True),
		("customer", "Link", False),
		("notes", "Text", False),
	],
)
def test_secrets_by_type_or_name_and_layout_fields_are_hidden(fieldname, fieldtype, hidden):
	assert policy.hidden({"fieldname": fieldname, "fieldtype": fieldtype}) is hidden


def test_only_open_submittable_types_without_external_effects_can_be_drafted():
	draftable = {**info(), "is_submittable": True}
	assert policy.draft_problem(draftable) is None
	assert "submittable" in policy.draft_problem({**draftable, "is_submittable": False})
	assert policy.draft_problem({**draftable, "name": "User"})
	for name in ("ToDo", "Communication", "Comment"):
		assert policy.draft_problem({**draftable, "name": name})
