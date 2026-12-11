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
PENDING_PREFIX = "agent_access_consent:"
CODE_KEEP = (
	24 * 60 * 60
)  # used and expired codes are kept a day, so that a replayed code still finds its grant
CODE_FIELDS = [
	"code_hash",
	"user",
	"client_id",
	"redirect_uri",
	"code_challenge",
	"resource",
	"scope",
	"expires",
	"used",
	"grant_name",
]
GRANT_FIELDS = [
	"user",
	"client_id",
	"scope",
	"resource",
	"revoked",
	"last_used",
	"access_token_hash",
	"access_expires",
	"refresh_token_hash",
	"refresh_expires",
	"retired_refresh_hashes",
]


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

	# --- the consent request waiting for the user: cache only, it lives 10 minutes ---

	def put_pending(self, request_id, data, ttl):
		frappe.cache.set_value(PENDING_PREFIX + request_id, data, expires_in_sec=ttl)

	def pop_pending(self, request_id):
		key = PENDING_PREFIX + request_id
		data = frappe.cache.get_value(key, expires=True)
		frappe.cache.delete_value(key)
		return data

	# --- codes ---

	def put_code(self, ident, data, now):
		frappe.db.sql(f"delete from `tab{CODE}` where expires < %s", now - CODE_KEEP)
		frappe.get_doc({"doctype": CODE, "name": ident, **data}).insert(ignore_permissions=True)

	def get_code(self, ident, for_update=False):
		row = frappe.db.get_value(CODE, ident, CODE_FIELDS, as_dict=True, for_update=for_update)
		return {**row, "used": bool(row.used), "expires": float(row.expires or 0)} if row else None

	def claim_code(self, ident):
		"""Mark the code used; True only for the one caller that changed it (single use, also under concurrency)."""
		frappe.db.sql(f"update `tab{CODE}` set used = 1 where name = %s and used = 0", ident)
		return frappe.db._cursor.rowcount == 1

	def set_code_grant(self, ident, grant_name):
		frappe.db.set_value(CODE, ident, "grant_name", grant_name, update_modified=False)

	# --- grants ---

	def create_grant(self, grant_name, data):
		frappe.get_doc({"doctype": GRANT, "name": grant_name, **data}).insert(ignore_permissions=True)

	def get_grant(self, grant_name):
		row = frappe.db.get_value(GRANT, grant_name, GRANT_FIELDS, as_dict=True)
		if not row:
			return None
		numbers = {key: float(row[key] or 0) for key in ("access_expires", "refresh_expires", "last_used")}
		return {**row, **numbers, "revoked": bool(row.revoked)}

	def rotate_refresh(self, grant_name, old_hash, access_hash, access_expires, refresh_hash, now):
		"""Replace the refresh token only if `old_hash` is still the current one (compare and swap)."""
		frappe.db.sql(
			f"update `tab{GRANT}` set access_token_hash = %s, access_expires = %s, refresh_token_hash = %s, last_used = %s,"
			" retired_refresh_hashes = concat(coalesce(retired_refresh_hashes, ''), %s)"
			" where name = %s and revoked = 0 and refresh_token_hash = %s",
			(access_hash, access_expires, refresh_hash, now, old_hash + "\n", grant_name, old_hash),
		)
		return frappe.db._cursor.rowcount == 1

	def revoke_grant(self, grant_name):
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where name = %s", grant_name)

	def user_enabled(self, user):
		return bool(frappe.db.get_value("User", user, "enabled"))

	def revoke_all(self):
		"""Revoke every grant and drop the pending codes (the module is switched off)."""
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where revoked = 0")
		frappe.db.sql(f"delete from `tab{CODE}`")

	def revoke_client(self, client_id):
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where revoked = 0 and client_id = %s", client_id)
		frappe.db.sql(f"delete from `tab{CODE}` where client_id = %s", client_id)
