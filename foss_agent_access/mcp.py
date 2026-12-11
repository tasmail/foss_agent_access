"""The MCP endpoint: the gate (`auth.mcp_gate`), then the protocol (`mcp_protocol.serve`). A thin wrapper around tested logic."""

import frappe

from foss_agent_access import audit, auth, clients, mcp_protocol
from foss_agent_access.api import to_response
from foss_agent_access.frappe_backend import FrappeBackend
from foss_agent_access.metadata import active_address
from foss_agent_access.store import FrappeStore


@frappe.whitelist(allow_guest=True, xss_safe=True, methods=["GET", "POST"])
def handle():
	store, flags = FrappeStore(), frappe.local.flags
	settings, grant = store.get_settings(), flags.get(auth.GRANT_FLAG)
	refusal = auth.mcp_gate(settings, grant, flags.get(auth.TOKEN_FLAG) is not None, frappe.session.user)
	if refusal:
		return to_response(refusal)
	request = frappe.request
	context = mcp_protocol.McpContext(
		active_address(settings),
		grant,
		FrappeBackend(),
		lambda: clients.origins(store),
		store.get_policy,
		lambda: frozenset(frappe.get_roles()),
		store,
		audit.safe_writer(
			store.add_log,
			store,
			lambda: frappe.log_error(title="Agent Access: the activity log cannot be written"),
		),
		frappe.local.request_ip,
		lambda: getattr(clients.find_client(grant["client_id"], store), "name", "unknown"),
	)
	return to_response(
		mcp_protocol.serve(
			mcp_protocol.McpRequest(
				request.method, request.headers, request.get_data(), request.content_type or ""
			),
			context,
		)
	)
