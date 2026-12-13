import json

import frappe

from foss_agent_access import tools
from foss_agent_access.frappe_backend import FrappeBackend
from tests.integration.conftest import PUBLIC


def email(name):
	from tests.integration.conftest import USERS

	return USERS[name][0]


def enable_module():
	settings = frappe.get_doc("Agent Access Settings")
	settings.disabled = 0
	settings.save()
	frappe.db.commit()


def run_tool(user, name, arguments, label="Integration Assistant"):
	"""Run a tool as `user` through the real backend; returns (is_error, data or message)."""
	frappe.set_user(email(user) if "@" not in user else user)
	result = tools.call(FrappeBackend(label), name, arguments)
	text = result["content"][0]["text"]
	return result["isError"], (text if result["isError"] else json.loads(text))


def mcp_context(user, store):
	"""An MCP context with the real backend and store."""
	from foss_agent_access import mcp_protocol

	return mcp_protocol.McpContext(
		PUBLIC,
		{"user": email(user), "client_id": "aac_x", "name": "g1"},
		FrappeBackend("Integration Assistant"),
		lambda: set(),
		counter=store,
		log=lambda row: None,
		ip="203.0.113.9",
	)
