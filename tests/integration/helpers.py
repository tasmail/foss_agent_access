import inspect
import json

import frappe

from foss_agent_access import policy, tools
from foss_agent_access.frappe_backend import FrappeBackend

PUBLIC = "https://erp.example.com"
ALL_ROLES = ("Faa User", "Faa Owner", "Faa Manager")
TYPES = ("Faa Order", "Faa Customer")


def email(name):
	from tests.integration.conftest import USERS

	return USERS[name][0]


def enable_module():
	"""Switch the module on; later work packages also need the roles that may connect and the policy rules."""
	settings = frappe.get_doc("Agent Access Settings")
	settings.enabled = 1
	settings.public_address = PUBLIC
	meta = frappe.get_meta("Agent Access Settings")
	if meta.has_field("connect_roles"):
		settings.set("connect_roles", [{"role": r} for r in ALL_ROLES])
		settings.set(
			"rules",
			[
				{"role": r, "document_type": t, "read": 1, "draft": t == "Faa Order"}
				for r in ALL_ROLES
				for t in TYPES
			],
		)
	settings.save()
	frappe.db.commit()


def run_tool(user, name, arguments, label="Integration Assistant"):
	"""Run a tool as `user` through the real backend; returns (is_error, data or message)."""
	frappe.set_user(email(user) if "@" not in user else user)
	backend = FrappeBackend()
	if "access" in inspect.signature(tools.call).parameters:
		rules = tuple((r, t, True, t == "Faa Order") for r in ALL_ROLES for t in TYPES)
		access = policy.Access(
			policy.Policy(frozenset(ALL_ROLES), rules),
			frozenset(frappe.get_roles()),
			frozenset({"agent.read", "agent.draft"}),
			label,
		)
		result = tools.call(backend, name, arguments, access)
	else:
		result = tools.call(backend, name, arguments)
	text = result["content"][0]["text"]
	return result["isError"], (text if result["isError"] else json.loads(text))


def mcp_context(user, store, scope="agent.read agent.draft"):
	"""An MCP context with the real backend, store policy and roles; the fields later work packages added are filled in
	when they exist, so that the same test runs on every branch of the stack."""
	import dataclasses

	from foss_agent_access import mcp_protocol

	names = {f.name for f in dataclasses.fields(mcp_protocol.McpContext)}
	extra = {"counter": store, "log": lambda row: None, "ip": "203.0.113.9"} if "counter" in names else {}
	return mcp_protocol.McpContext(
		PUBLIC,
		{"user": email(user), "scope": scope, "client_id": "aac_x", "name": "g1"},
		FrappeBackend(),
		lambda: set(),
		store.get_policy(),
		frozenset(frappe.get_roles()),
		client_name="Integration Assistant",
		**extra,
	)
