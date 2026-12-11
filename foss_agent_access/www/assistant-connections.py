from urllib.parse import quote

import frappe
from frappe import _
from frappe.sessions import get_csrf_token

from foss_agent_access import pages
from foss_agent_access.store import FrappeStore

no_cache = 1


def get_context(context):
	"""The user's own connected assistants; a guest is sent to log in first."""
	if frappe.session.user == "Guest":
		frappe.local.flags.redirect_location = "/login?redirect-to=" + quote(
			frappe.request.full_path, safe=""
		)
		raise frappe.Redirect
	context.no_cache = 1
	context.update(pages.connections_data(frappe.session.user, FrappeStore(), _))
	context.csrf_token = get_csrf_token()
