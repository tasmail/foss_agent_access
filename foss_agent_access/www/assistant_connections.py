from datetime import datetime, timezone
from urllib.parse import quote

import frappe
from frappe import _
from frappe.sessions import get_csrf_token
from frappe.utils import convert_utc_to_system_timezone, format_datetime

from foss_agent_access import pages
from foss_agent_access.store import FrappeStore

no_cache = 1


def when(epoch):
	"""A time in the user's format and the site's time zone."""
	utc = datetime.fromtimestamp(epoch, timezone.utc).replace(tzinfo=None)
	return format_datetime(convert_utc_to_system_timezone(utc))


def get_context(context):
	"""The user's own connected assistants; a guest is sent to log in first."""
	if frappe.session.user == "Guest":
		frappe.local.flags.redirect_location = "/login?redirect-to=" + quote(
			frappe.request.full_path, safe=""
		)
		raise frappe.Redirect
	context.no_cache = 1
	context.update(pages.connections_data(frappe.session.user, FrappeStore(), _, when=when))
	context.csrf_token = get_csrf_token()
