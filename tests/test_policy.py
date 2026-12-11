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
