"""The database and cache behind the OAuth layer: the only module besides the DocType controllers that touches Frappe.

It needs a bench to run for real; unit tests replace it with `tests/fakes.py` for the logic, and run this module against a
recorder of `frappe.db` (`tests/test_store.py`) to pin the SQL guards. The SQL is kept to single statements whose effect
is easy to read. Time values are epoch seconds (Float fields).

A lost race is reported to the caller as `False`, never raised: MariaDB 11.6 and later with snapshot isolation answers a
write to a row changed after the snapshot with an error that Frappe raises as `QueryDeadlockError`; the transaction is
then rolled back so that the caller's next statement sees the winner's row.
"""

import frappe

from foss_agent_access.config import RETIRED_ENTRY, RETIRED_KEEP, Settings

GRANT = "Agent Access Grant"
CODE = "Agent Access Code"
CLIENT = "Agent Access Client"
SETTINGS = "Agent Access Settings"
LOG = "Agent Access Log"
PENDING_PREFIX = "agent_access_consent:"
COUNTER_PREFIX = "agent_access_limit:"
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
		return Settings(bool(frappe.db.get_single_value(SETTINGS, "disabled")), frappe.utils.get_url())

	# --- clients: the redirect URIs are kept one per line ---

	def get_client(self, client_id):
		row = frappe.db.get_value(CLIENT, client_id, ["name", "display_name", "redirect_uris"], as_dict=True)
		if not row:
			return None
		return {
			"client_id": row.name,
			"name": row.display_name,
			"redirect_uris": (row.redirect_uris or "").split("\n"),
		}

	def add_client(self, client_id, name, redirect_uris):
		frappe.get_doc(
			{
				"doctype": CLIENT,
				"name": client_id,
				"display_name": name,
				"redirect_uris": "\n".join(redirect_uris),
			}
		).insert(ignore_permissions=True)

	def count_clients(self):
		return frappe.db.count(CLIENT)

	def delete_unused_clients(self, now):
		"""Delete the clients without a live grant: after a day when they never had a grant, after 30 days otherwise."""
		frappe.db.sql(
			f"""delete from `tab{CLIENT}` where name not in (select client_id from `tab{GRANT}`
			where revoked = 0 and refresh_expires > %(now)s and client_id is not null) and (creation < %(month)s
			or (creation < %(day)s and name not in (select client_id from `tab{GRANT}` where client_id is not null)))""",
			{
				"now": now,
				"month": frappe.utils.add_days(frappe.utils.now_datetime(), -30),
				"day": frappe.utils.add_days(frappe.utils.now_datetime(), -1),
			},
		)

	def client_redirect_uris(self):
		return [
			uri
			for text in frappe.db.sql_list(f"select redirect_uris from `tab{CLIENT}`")
			for uri in (text or "").split("\n")
		]

	# --- the consent request waiting for the user: cache only, it lives 10 minutes ---

	def put_pending(self, request_id, data, ttl):
		frappe.cache.set_value(PENDING_PREFIX + request_id, data, expires_in_sec=ttl)

	def peek_pending(self, request_id):
		"""Read a consent request without taking it (the consent page shows it; the POST takes it)."""
		return frappe.cache.get_value(PENDING_PREFIX + request_id, expires=True)

	def pop_pending(self, request_id):
		"""Take the request out of the cache; of two concurrent calls only the one whose delete removed the key gets it."""
		key = PENDING_PREFIX + request_id
		data = frappe.cache.get_value(key, expires=True)
		if data is None:
			return None
		full_key = frappe.cache.make_key(key)
		frappe.local.cache.pop(full_key, None)
		return data if frappe.cache.delete(full_key) == 1 else None

	# --- codes ---

	def put_code(self, ident, data, now):
		frappe.db.sql(f"delete from `tab{CODE}` where expires < %s", now - CODE_KEEP)
		frappe.get_doc({"doctype": CODE, "name": ident, **data}).insert(ignore_permissions=True)

	def get_code(self, ident, for_update=False):
		row = frappe.db.get_value(CODE, ident, CODE_FIELDS, as_dict=True, for_update=for_update)
		return {**row, "used": bool(row.used), "expires": float(row.expires or 0)} if row else None

	def claim_code(self, ident):
		"""Mark the code used; True only for the one caller that changed it (single use, also under concurrency)."""
		try:
			frappe.db.sql(f"update `tab{CODE}` set used = 1 where name = %s and used = 0", ident)
		except frappe.QueryDeadlockError:
			frappe.db.rollback()
			return False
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
		return {**row, **numbers, "revoked": bool(row.revoked), "name": grant_name}

	def rotate_refresh(self, grant_name, old_hash, access_hash, access_expires, refresh_hash, now):
		"""Replace the refresh token only if `old_hash` is still the current one (compare and swap)."""
		try:
			frappe.db.sql(
				f"update `tab{GRANT}` set access_token_hash = %s, access_expires = %s, refresh_token_hash = %s, last_used = %s,"
				" retired_refresh_hashes = right(concat(coalesce(retired_refresh_hashes, ''), %s), %s)"
				" where name = %s and revoked = 0 and refresh_token_hash = %s",
				(
					access_hash,
					access_expires,
					refresh_hash,
					now,
					old_hash + "\n",
					RETIRED_KEEP * RETIRED_ENTRY,
					grant_name,
					old_hash,
				),
			)
		except frappe.QueryDeadlockError:
			frappe.db.rollback()
			return False
		return frappe.db._cursor.rowcount == 1

	def revoke_grant(self, grant_name):
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where name = %s", grant_name)

	def grants_of(self, user):
		return [
			{
				**row,
				"last_used": float(row.last_used or 0),
				"refresh_expires": float(row.refresh_expires or 0),
			}
			for row in frappe.get_all(
				GRANT,
				filters={"user": user, "revoked": 0},
				fields=["name", "client_id", "last_used", "refresh_expires"],
				order_by="creation desc",
				limit_page_length=100,
			)
		]

	# --- counters and the activity log ---

	def incr(self, key, amount, ttl):
		"""Add to a counter in the cache and return its value; the first write sets the expiry."""
		full_key = frappe.cache.make_key(COUNTER_PREFIX + key)
		value = int(frappe.cache.incrby(full_key, amount))
		if value == amount:
			frappe.cache.expire(full_key, ttl)
		return value

	def add_log(self, entry):
		frappe.get_doc({"doctype": LOG, **entry}).insert(ignore_permissions=True)

	def user_allowed(self, user):
		"""An enabled System User other than Administrator (D5); Website Users and guests never."""
		if user == "Administrator":
			return False
		row = frappe.db.get_value("User", user, ["enabled", "user_type"], as_dict=True)
		return bool(row and row.enabled and row.user_type == "System User")

	def revoke_all(self):
		"""Revoke every grant and drop the pending codes (the module is switched off)."""
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where revoked = 0")
		frappe.db.sql(f"delete from `tab{CODE}`")

	def revoke_client(self, client_id):
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where revoked = 0 and client_id = %s", client_id)
		frappe.db.sql(f"delete from `tab{CODE}` where client_id = %s", client_id)
