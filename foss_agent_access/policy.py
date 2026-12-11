"""What an assistant may never open (plan 6.2) and what is closed by default (plan 6.6).

The hard denylist cannot be lifted by anyone. The external-content types are closed by default because other people write
their content, which makes them a vector for prompt injection; an administrator may open them knowingly later.
"""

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
EXTERNAL_CONTENT = frozenset({"Issue", "Lead"})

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


def denial(info):
	"""Why a document type is closed to assistants, or None. `info` has name, module, issingle and istable."""
	name = info["name"]
	if name in DENYLIST or name.startswith(DENIED_PREFIXES):
		return "denylisted"
	if info.get("module") in DENIED_MODULES:
		return "system module"
	if info.get("issingle") or info.get("istable"):
		return "settings or child table"
	if name in EXTERNAL_CONTENT:
		return "externally authored content"
	return None
