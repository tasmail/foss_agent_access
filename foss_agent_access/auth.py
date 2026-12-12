"""Token confinement (plan 6.1): our access token is accepted on the MCP endpoint and nowhere else.

Two hooks work together. `strip_bearer` (`before_request`) runs first. For a token of ours on exactly the MCP path and
without a `cmd` key it takes the token out of the request, so that Frappe does not answer its own plain 401 and the endpoint
can answer ours, and remembers it. In every other case the header stays. `authenticate` (`auth_hooks`) then refuses a request
that still carries a token of ours (Frappe would otherwise let it through as a guest or as the cookie user), and for the
remembered token sets the session user. Frappe's own bearer validation never sees our tokens, so no Frappe route resolves
them to a user. Fail closed: any doubt is a 401.
"""

from foss_agent_access import config, oauth, tokens
from foss_agent_access.metadata import active_address, unauthorized
from foss_agent_access.reply import forbidden

TOKEN_FLAG = "agent_access_token"
GRANT_FLAG = "agent_access_grant"


def parse_bearer(header):
	"""The token of a header written as Frappe reads it: two parts split on one space, the scheme in any case."""
	parts = (header or "").split(" ")
	return parts[1] if len(parts) == 2 and parts[0].lower() == "bearer" else None


def strip_bearer():
	"""`before_request`: set our token aside on the MCP path; leave it in place everywhere else."""
	import frappe

	token = parse_bearer(frappe.get_request_header("Authorization", ""))
	if not tokens.looks_ours(token):
		return
	request = frappe.local.request
	if request.path != config.MCP_PATH or "cmd" in frappe.local.form_dict:
		return
	if frappe.override_whitelisted_method(config.MCP_METHOD) != config.MCP_METHOD:
		return
	frappe.local.flags[TOKEN_FLAG] = token
	request.environ.pop("HTTP_AUTHORIZATION", None)


def authenticate():
	"""`auth_hooks`: refuse a token of ours that was left in place; log in the user of a valid token set aside."""
	import frappe

	if tokens.looks_ours(parse_bearer(frappe.get_request_header("Authorization", ""))):
		raise frappe.AuthenticationError
	token = frappe.local.flags.get(TOKEN_FLAG)
	if not token:
		return
	from foss_agent_access.store import FrappeStore

	store = FrappeStore()
	base = active_address(store.get_settings())
	grant = oauth.authenticate(token, store, base) if base else None
	if grant:
		# Frappe's own `validate_auth` also does this for a user changed by a hook (recent 15.x); older 15.x does not.
		check_ip = getattr(frappe.auth, "validate_ip_address", None)
		if check_ip:
			check_ip(grant["user"])
		form_dict = frappe.local.form_dict
		frappe.set_user(grant["user"])
		frappe.local.form_dict = form_dict
		frappe.local.flags[GRANT_FLAG] = grant


def mcp_gate(settings, grant, token_presented, session_user):
	"""Before the MCP endpoint does anything: 403 while off, 401 with the challenge without a valid token, else None."""
	base = active_address(settings)
	if base is None:
		return forbidden()
	if grant is None or session_user != grant["user"]:  # the session must be the token's user, else refuse
		return unauthorized(base, token_presented)
	return None
