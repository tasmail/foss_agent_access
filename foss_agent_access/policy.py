"""What an assistant may never open or set, whatever the user's own permissions (plan 6.2).

This is fixed in the code and nobody can lift it. Everything else follows the connected user's ordinary Frappe permissions.
"""

import re

DENYLIST = frozenset(
	{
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
		"Console Log",
		"Route History",
		"Personal Data Deletion Request",
		"Personal Data Download Request",
		"Web Form",
		"Web Form Request",
	}
)
DENIED_PREFIXES = ("OAuth ", "Agent Access ")
DENIED_MODULES = frozenset({"Core", "Integrations", "Email", "Custom"})

# Fields that are never returned or selectable: secrets and layout elements that hold no data.
HIDDEN_FIELDTYPES = frozenset(
	{
		"Password",
		"Section Break",
		"Column Break",
		"Tab Break",
		"HTML",
		"Button",
		"Fold",
		"Heading",
		"Table",
		"Table MultiSelect",
		"Image",
		"Signature",
	}
)
# Fields whose name says they hold a secret are treated like Password fields.
SECRET_NAME = re.compile(
	r"secret|token|password|passwd|credential|(api|access|consumer|encryption|auth|app|private)_?key",
	re.IGNORECASE,
)


def hidden(field):
	"""A field that is never returned, selected, filtered on or set: a secret (by type or name) or a layout element."""
	return field["fieldtype"] in HIDDEN_FIELDTYPES or bool(SECRET_NAME.search(field.get("fieldname") or ""))


def denial(info):
	"""Why a document type is closed to assistants, or None. `info` has name, module, issingle and istable."""
	name = info["name"]
	if name in DENYLIST or name.startswith(DENIED_PREFIXES):
		return "denylisted"
	if info.get("module") in DENIED_MODULES:
		return "system module"
	if info.get("issingle") or info.get("istable"):
		return "settings or child table"
	return None


# Types whose insert has known external effects: never draftable (plan 6.2).
NO_DRAFT = frozenset({"ToDo", "Communication", "Comment"})

# Fields a draft may never set: besides the hidden and layout types, files (an assistant must not point at a stored file).
NO_DRAFT_FIELDTYPES = HIDDEN_FIELDTYPES | {"Attach", "Attach Image", "Signature"}

FORBIDDEN_DRAFT_KEYS = frozenset(
	{
		"doctype",
		"name",
		"owner",
		"creation",
		"modified",
		"modified_by",
		"docstatus",
		"idx",
		"amended_from",
		"naming_series",
		"parent",
		"parenttype",
		"parentfield",
	}
)


def draft_problem(info):
	"""Why a type cannot be drafted, or None. `info` adds `is_submittable` to what `denial` reads."""
	if denial(info):
		return "closed to assistants"
	if info["name"] in NO_DRAFT:
		return "its insert has external effects"
	if not info.get("is_submittable"):
		return "only submittable types can be drafted (for others an insert is final)"
	return None
