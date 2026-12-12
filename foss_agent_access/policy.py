"""What an assistant may never open (plan 6.2) and what is closed by default (plan 6.6).

The hard denylist cannot be lifted by anyone. The external-content types are closed by default because other people write
their content, which makes them a vector for prompt injection; an administrator may open them knowingly later.
"""

from dataclasses import dataclass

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


# Types whose insert has known external effects: never draftable, whatever the policy says (plan 6.2).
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


@dataclass(frozen=True)
class Policy:
	"""What the administrator allowed: the roles that may connect and the rules `(role, document type, read, draft)`."""

	connect_roles: frozenset = frozenset()
	rules: tuple = ()


def may_connect(policy, user, roles):
	"""Whether a user may have an assistant: a role of the whitelist, never the Administrator user (D5).

	System Manager is not special: it is allowed only when the administrator lists it."""
	return user != "Administrator" and bool(set(roles) & policy.connect_roles)


def allows(policy, roles, doctype, mode):
	"""Whether one of the user's roles has a rule for the type: `read` (a draft rule includes it) or `draft`."""
	for role, rule_doctype, read, draft in policy.rules:
		if role in roles and rule_doctype == doctype and (draft if mode == "draft" else read or draft):
			return True
	return False


def draft_problem(info):
	"""Why a type cannot be drafted, or None. `info` adds `is_submittable` to what `denial` reads."""
	if denial(info):
		return "closed to assistants"
	if info["name"] in NO_DRAFT:
		return "its insert has external effects"
	if not info.get("is_submittable"):
		return "only submittable types can be drafted (for others an insert is final)"
	return None


EVERYBODY = frozenset({"All", "Guest", "Desk User"})  # roles every (desk) user holds


def connect_role_problems(roles):
	"""A role that every user has cannot be the gate for who may connect."""
	return [
		f"The role {role} is held by every user and cannot be used here"
		for role in roles
		if role in EVERYBODY
	]


def can_draft(policy, roles):
	"""Whether any rule that applies to these roles allows drafts (otherwise the draft tool could only fail)."""
	return any(draft and role in roles for role, _doctype, _read, draft in policy.rules)


def rule_problems(rules, info_of, blockers_of=None):
	"""The problems of a policy table, as texts; `info_of(doctype)` gives the type's info or None and `blockers_of(doctype)`
	what on the site would act on a draft of it. Rules of several roles combine as a union: the most permissive wins."""
	problems, seen = [], set()
	for role, doctype, read, draft in rules:
		if role in EVERYBODY:
			problems.append(f"The role {role} is held by every user and cannot be used in a rule")
		if (role, doctype) in seen:
			problems.append(f"{role} / {doctype} is listed twice")
		seen.add((role, doctype))
		info = info_of(doctype)
		if info is None:
			problems.append(f"{doctype} is not a document type")
		elif denial(info):
			problems.append(f"{doctype} is closed to assistants ({denial(info)})")
		elif draft and draft_problem(info):
			problems.append(f"{doctype} cannot be drafted: {draft_problem(info)}")
		elif draft and blockers_of and blockers_of(doctype):
			problems.append(
				f"{doctype} cannot be drafted here: {', '.join(blockers_of(doctype))} would act on it"
			)
		if not read and not draft:
			problems.append(f"{role} / {doctype} allows nothing")
	return problems


@dataclass(frozen=True)
class Access:
	"""What one connection may do: the policy and the user's roles, and the scopes of the grant."""

	policy: Policy
	roles: frozenset
	scopes: frozenset
	label: str = ""  # the assistant's name, written on the drafts it makes

	def allows(self, doctype, mode):
		scope = "agent.draft" if mode == "draft" else "agent.read"
		return scope in self.scopes and allows(self.policy, self.roles, doctype, mode)
