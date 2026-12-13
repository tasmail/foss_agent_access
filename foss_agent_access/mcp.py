"""The MCP endpoint: the gate (`auth.mcp_gate`), then the protocol (`mcp_protocol.serve`). A thin wrapper around tested logic."""

import frappe

from foss_agent_access import auth, clients, mcp_protocol
from foss_agent_access.api import to_response
from foss_agent_access.frappe_backend import FrappeBackend
from foss_agent_access.metadata import active_address
from foss_agent_access.store import FrappeStore


def _add_log(store, entry):
	"""A failing log write never fails the call; the Error Log gets the exception type only, never a value."""
	try:
		store.add_log(entry)
	except Exception as error:  # noqa: BLE001
		frappe.log_error(title="Agent Access Log write failed", message=type(error).__name__)


@frappe.whitelist(allow_guest=True, xss_safe=True, methods=["GET", "POST"])
def handle():
	store, flags = FrappeStore(), frappe.local.flags
	settings, grant = store.get_settings(), flags.get(auth.GRANT_FLAG)
	refusal = auth.mcp_gate(settings, grant, flags.get(auth.TOKEN_FLAG) is not None, frappe.session.user)
	if refusal:
		return to_response(refusal)
	request = frappe.request
	client = clients.find_client(grant["client_id"], store)
	context = mcp_protocol.McpContext(
		active_address(settings),
		grant,
		FrappeBackend(client.name if client else "unknown"),
		store,
		lambda entry: _add_log(store, entry),
		frappe.local.request_ip,
	)
	return to_response(
		mcp_protocol.serve(
			mcp_protocol.McpRequest(
				request.method, request.headers, request.get_data(), request.content_type or ""
			),
			context,
		)
	)
