"""The database and cache behind the OAuth layer: the only module besides the DocType controllers that touches Frappe.

It needs a bench to run for real; unit tests replace it with `tests/fakes.py` for the logic, and run this module against a
recorder of `frappe.db` (`tests/test_store.py`) to pin the SQL guards. The SQL is kept to single statements whose effect
is easy to read. Time values are epoch seconds (Float fields).

A lost race is reported to the caller as `False`, never raised: MariaDB 11.6 and later with snapshot isolation answers a
write to a row changed after the snapshot with an error that Frappe raises as `QueryDeadlockError`; the transaction is
then rolled back so that the caller's next statement sees the winner's row.
"""

import frappe

from foss_agent_access.config import (
	LOG_DELETE_BATCH,
	LOG_DELETE_BATCHES,
	RETIRED_ENTRY,
	RETIRED_KEEP,
	Settings,
)
from foss_agent_access.policy import Policy, may_connect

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
		enabled, address = (
			frappe.db.get_single_value(SETTINGS, field) for field in ("enabled", "public_address")
		)
		return Settings(bool(enabled), address or "")

	def get_admin_client(self, client_id):
		row = frappe.db.get_value(
			CLIENT, client_id, ["name", "display_name", "loopback", "owner"], as_dict=True
		)
		if not row:
			return None
		uris = frappe.db.sql_list(
			"select uri from `tabAgent Access Redirect URI` where parent = %s and parenttype = %s order by idx",
			(client_id, CLIENT),
		)
		return {
			"client_id": row.name,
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
				fields=["name", "client_id", "scope", "last_used", "refresh_expires"],
				order_by="creation desc",
				limit_page_length=100,
			)
		]

	def get_policy(self):
		"""The roles that may connect and the rules of the policy table, from the settings."""
		rows = frappe.db.sql(
			"select role, document_type, `read`, `draft` from `tabAgent Access Rule` where parent = %s and parenttype = %s",
			(SETTINGS, SETTINGS),
		)
		roles = frappe.db.sql_list(
			"select role from `tabAgent Access Role` where parent = %s and parenttype = %s",
			(SETTINGS, SETTINGS),
		)
		return Policy(
			frozenset(roles),
			tuple((role, doctype, bool(read), bool(draft)) for role, doctype, read, draft in rows),
		)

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

	def get_retention_days(self):
		return frappe.db.get_single_value(SETTINGS, "log_retention_days")

	def delete_logs_older_than(self, days):
		"""Delete in batches of a few thousand, committing between them, so that one run never holds a long transaction;
		a run is capped, the next day's run continues."""
		cutoff = frappe.utils.add_days(frappe.utils.now_datetime(), -days)
		for _ in range(LOG_DELETE_BATCHES):
			frappe.db.sql(f"delete from `tab{LOG}` where creation < %s limit {int(LOG_DELETE_BATCH)}", cutoff)
			deleted = frappe.db._cursor.rowcount
			frappe.db.commit()
			if deleted < LOG_DELETE_BATCH:
				break

	def full_name(self, user):
		return frappe.utils.get_fullname(user)

	def user_allowed(self, user):
		"""The user is enabled and has a role the administrator lets connect assistants."""
		if not frappe.db.get_value("User", user, "enabled"):
			return False
		return may_connect(self.get_policy(), user, frappe.get_roles(user))

	def revoke_all(self):
		"""Revoke every grant and drop the pending codes (the module is switched off)."""
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where revoked = 0")
		frappe.db.sql(f"delete from `tab{CODE}`")

	def revoke_client(self, client_id):
		frappe.db.sql(f"update `tab{GRANT}` set revoked = 1 where revoked = 0 and client_id = %s", client_id)
		frappe.db.sql(f"delete from `tab{CODE}` where client_id = %s", client_id)
