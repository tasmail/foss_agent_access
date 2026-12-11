"""The MCP endpoint. In this work package it is a stub that proves the authentication: 401 with the challenge without a
valid token of ours, `{}` with one. The protocol itself comes with the next work package."""

import frappe

from foss_agent_access import auth
from foss_agent_access.api import to_response
from foss_agent_access.store import FrappeStore


@frappe.whitelist(allow_guest=True, xss_safe=True, methods=["GET", "POST"])
def handle():
	flags = frappe.local.flags
	reply = auth.mcp_reply(
		FrappeStore().get_settings(), flags.get(auth.GRANT_FLAG), flags.get(auth.TOKEN_FLAG) is not None
	)
	return to_response(reply)
