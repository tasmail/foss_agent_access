"""The HTTP routes of the OAuth layer: thin wrappers that read the request, call the logic and build the response.

Everything that decides something is in `metadata.py` and the modules it uses, which tests run without a bench. These
functions are guest-callable on purpose: the assistant has no session. Each answers 403 while the module is off.
"""

import frappe
from werkzeug.wrappers import Response

from foss_agent_access import metadata
from foss_agent_access.store import FrappeStore


def to_response(reply):
	return Response(reply.body, status=reply.status, headers=reply.headers, content_type=reply.content_type)


@frappe.whitelist(allow_guest=True, methods=["GET"])
def protected_resource_metadata():
	return to_response(metadata.document_reply("resource", FrappeStore().get_settings()))


@frappe.whitelist(allow_guest=True, methods=["GET"])
def authorization_server_metadata():
	return to_response(metadata.document_reply("server", FrappeStore().get_settings()))
