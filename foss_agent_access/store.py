"""The database and cache behind the OAuth layer: the only module besides the DocType controllers that touches Frappe.

It needs a bench, so unit tests replace it with `tests/fakes.py`; the SQL here is kept to single statements whose
effect is easy to read. Time values are epoch seconds (Float fields).
"""

import frappe

from foss_agent_access.config import Settings

GRANT = "Agent Access Grant"
CODE = "Agent Access Code"
CLIENT = "Agent Access Client"
SETTINGS = "Agent Access Settings"


class FrappeStore:
	def get_settings(self):
		enabled, address = (
			frappe.db.get_single_value(SETTINGS, field) for field in ("enabled", "public_address")
		)
		return Settings(bool(enabled), address or "")

	def get_admin_client(self, client_id):
		row = frappe.db.get_value(CLIENT, client_id, ["display_name", "loopback", "owner"], as_dict=True)
		if not row:
			return None
		uris = frappe.db.sql_list(
			"select uri from `tabAgent Access Redirect URI` where parent = %s and parenttype = %s order by idx",
			(client_id, CLIENT),
		)
		return {
			"name": row.display_name,
			"loopback": bool(row.loopback),
			"redirect_uris": uris,
			"added_by": row.owner,
		}

	def admin_redirect_uris(self):
		return frappe.db.sql_list(
			"select uri from `tabAgent Access Redirect URI` where parenttype = %s", CLIENT
		)

	def revoke_all(self):
		"""Revoke every grant and drop the pending codes (the module is switched off)."""
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where revoked = 0")
		frappe.db.sql(f"delete from `tab{CODE}`")

	def revoke_client(self, client_id):
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where revoked = 0 and client_id = %s", client_id)
		frappe.db.sql(f"delete from `tab{CODE}` where client_id = %s", client_id)
