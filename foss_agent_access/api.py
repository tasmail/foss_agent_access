"""The HTTP routes of the OAuth layer: thin wrappers that read the request, call the logic and build the response.

Everything that decides something is in `metadata.py` and the modules it uses, which tests run without a bench. These
functions are guest-callable on purpose: the assistant has no session. Each answers 403 while the module is off.
"""

from urllib.parse import quote

import frappe
from frappe.rate_limiter import rate_limit
from werkzeug.wrappers import Response

from foss_agent_access import clients, config, metadata, oauth
from foss_agent_access.reply import forbidden, redirect
from foss_agent_access.store import FrappeStore


def to_response(reply):
	return Response(reply.body, status=reply.status, headers=reply.headers, content_type=reply.content_type)


@frappe.whitelist(allow_guest=True, methods=["GET"])
def protected_resource_metadata():
	return to_response(metadata.document_reply("resource", FrappeStore().get_settings()))


@frappe.whitelist(allow_guest=True, methods=["GET"])
def authorization_server_metadata():
	return to_response(metadata.document_reply("server", FrappeStore().get_settings()))


@frappe.whitelist(allow_guest=True, xss_safe=True, methods=["GET"])
@rate_limit(limit=config.GUEST_PER_IP_PER_MINUTE, seconds=60)
def authorize():
	"""The authorization endpoint: validate, send a guest to log in, show the consent page."""
	outcome = oauth.begin_authorization(
		frappe.request.args.to_dict(flat=False),
		frappe.session.user,
		FrappeStore(),
	)
	if isinstance(outcome, oauth.NeedLogin):
		return to_response(redirect("/login?redirect-to=" + quote(frappe.request.full_path, safe=""), 302))
	if isinstance(outcome, oauth.Consent):
		return to_response(redirect(f"{config.CONSENT_PAGE}?request_id={outcome.request_id}", 302))
	return to_response(outcome)


@frappe.whitelist(methods=["POST"])
def consent():
	"""The consent POST: only a browser session that passed Frappe's CSRF check, never a request with an Authorization header.

	Frappe skips its CSRF check when the session holds no token, so a session without one is refused here; the
	`request_id` that only the consent page of this session holds is a second guard.
	"""
	if not oauth.consent_allowed(
		frappe.get_request_header("Authorization"), frappe.session.data.get("csrf_token")
	):
		return to_response(forbidden())
	form = frappe.request.form.to_dict(flat=False)
	return to_response(
		oauth.friendly_consent_reply(oauth.decide(form, frappe.session.user, FrappeStore()), form)
	)


@frappe.whitelist(allow_guest=True, xss_safe=True, methods=["POST"])
@rate_limit(limit=config.GUEST_PER_IP_PER_MINUTE, seconds=60)
def token():
	"""The token endpoint; the parameters come from the form body only, never from the query string."""
	return to_response(oauth.token(frappe.request.form.to_dict(flat=False), FrappeStore()))


@frappe.whitelist(allow_guest=True, xss_safe=True, methods=["POST"])
@rate_limit(limit=config.GUEST_PER_IP_PER_MINUTE, seconds=60)
def revoke():
	return to_response(oauth.revoke(frappe.request.form.to_dict(flat=False), FrappeStore()))


@frappe.whitelist(allow_guest=True, xss_safe=True, methods=["POST"])
@rate_limit(limit=config.REGISTER_PER_HOUR, seconds=60 * 60)
def register():
	"""RFC 7591 dynamic client registration of a public client; the metadata is the JSON body."""
	return to_response(clients.register(frappe.request.get_data(), FrappeStore()))


@frappe.whitelist(methods=["POST"])
def disconnect():
	"""A user ends one of their own grants; same guard as the consent POST (a browser session with a CSRF token)."""
	if not oauth.consent_allowed(
		frappe.get_request_header("Authorization"), frappe.session.data.get("csrf_token")
	):
		return to_response(forbidden())
	return to_response(
		oauth.disconnect(frappe.request.form.to_dict(flat=False), frappe.session.user, FrappeStore())
	)
