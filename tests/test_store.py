"""`store.py` against a recorder of `frappe.db` and `frappe.cache`: pins the SQL guards that make the races safe.

This does not replace a run on a bench (concurrency and MariaDB behaviour are checked there); it makes sure that the
statements keep their guards and that the answers of the database are read the right way round.
"""

import importlib
import sys
import types

import pytest

from foss_agent_access import config, oauth, tokens


class Row(dict):
	__getattr__ = dict.get


class QueryDeadlockError(Exception):
	pass


class FakeDB:
	def __init__(self):
		self.statements, self.rowcount, self.fail, self.rollbacks = [], 1, False, 0
		self.commits, self.rowcounts = 0, []
		self._cursor = types.SimpleNamespace()
		self.values, self.lists, self.singles = {}, [], {}

	def sql(self, query, values=()):
		self.statements.append((query, values))
		if self.fail:
			raise QueryDeadlockError
		self._cursor.rowcount = self.rowcounts.pop(0) if self.rowcounts else self.rowcount
		return self.sql_rows

	def sql_list(self, query, values=()):
		self.statements.append((query, values))
		return self.lists

	sql_rows = ()

	def get_value(self, doctype, name, fields, as_dict=False, for_update=False):
		self.statements.append(("get_value", doctype, name, tuple(fields), for_update))
		return self.values.get((doctype, name))

	def get_single_value(self, doctype, field):
		return self.singles.get(field)

	def set_value(self, *args, **kwargs):
		self.statements.append(("set_value", args, kwargs))

	def rollback(self):
		self.rollbacks += 1

	def commit(self):
		self.commits += 1


class FakeCache:
	def __init__(self):
		self.data, self.delete_result = {}, None

	def make_key(self, key):
		return b"site|" + key.encode()

	def set_value(self, key, value, expires_in_sec=None):
		self.data[self.make_key(key)] = (value, expires_in_sec)

	def get_value(self, key, expires=False):
		entry = self.data.get(self.make_key(key))
		return entry[0] if entry else None

	def delete(self, *keys):
		if self.delete_result is not None:
			return self.delete_result
		return sum(self.data.pop(key, None) is not None for key in keys)


@pytest.fixture
def fake(monkeypatch):
	frappe = types.ModuleType("frappe")
	frappe.QueryDeadlockError = QueryDeadlockError
	frappe.db, frappe.cache = FakeDB(), FakeCache()
	frappe.local = types.SimpleNamespace(cache={})
	frappe.inserted = []

	class Doc:
		def __init__(self, values):
			self.values = values

		def insert(self, ignore_permissions=False):
			assert ignore_permissions
			frappe.inserted.append(self.values)

	frappe.get_doc = Doc
	frappe.get_all = lambda *args, **kwargs: frappe.get_all_rows.append((args, kwargs)) or frappe.grant_rows
	frappe.get_all_rows, frappe.grant_rows = [], []
	monkeypatch.setitem(sys.modules, "frappe", frappe)
	monkeypatch.delitem(sys.modules, "foss_agent_access.store", raising=False)
	module = importlib.import_module("foss_agent_access.store")
	yield frappe, module.FrappeStore()
	monkeypatch.delitem(sys.modules, "foss_agent_access.store", raising=False)


def last_sql(frappe):
	return frappe.db.statements[-1]


def test_a_code_is_claimed_only_while_unused_and_only_one_caller_wins(fake):
	frappe, store = fake
	assert store.claim_code("c1") is True
	query, values = last_sql(frappe)
	assert "set used = 1" in query and "where name = %s and used = 0" in query and values == "c1"
	frappe.db.rowcount = 0
	assert store.claim_code("c1") is False


def test_a_lost_claim_under_snapshot_isolation_is_a_false_not_an_error(fake):
	frappe, store = fake
	frappe.db.fail = True
	assert store.claim_code("c1") is False
	assert frappe.db.rollbacks == 1


def test_the_refresh_swap_is_guarded_by_the_old_hash_and_the_grant_not_being_revoked(fake):
	frappe, store = fake
	assert store.rotate_refresh("g1", "old", "newaccess", 5.0, "newrefresh", 3.0) is True
	query, values = last_sql(frappe)
	assert query.endswith("where name = %s and revoked = 0 and refresh_token_hash = %s")
	assert values[-2:] == ("g1", "old") and values[0] == "newaccess" and values[2] == "newrefresh"
	assert "retired_refresh_hashes = right(concat(coalesce(retired_refresh_hashes, ''), %s), %s)" in query
	assert values[4:6] == ("old\n", config.RETIRED_KEEP * config.RETIRED_ENTRY)
	frappe.db.rowcount = 0
	assert store.rotate_refresh("g1", "old", "a", 1.0, "b", 1.0) is False
	frappe.db.rowcount = 2
	assert (
		store.rotate_refresh("g1", "old", "a", 1.0, "b", 1.0) is False
	)  # only exactly one row counts as a win


def test_a_lost_refresh_swap_under_snapshot_isolation_is_a_false_not_an_error(fake):
	frappe, store = fake
	frappe.db.fail = True
	assert store.rotate_refresh("g1", "old", "a", 1.0, "b", 1.0) is False
	assert frappe.db.rollbacks == 1


def test_the_sql_trim_keeps_the_same_entries_as_the_tested_helper():
	"""`right(text, KEEP * 65)` on whole 65 character entries is the helper's last KEEP entries."""
	kept = ""
	for i in range(config.RETIRED_KEEP * 2 + 3):
		old = tokens.digest(str(i))
		sql_result = (kept + old + "\n")[-config.RETIRED_KEEP * config.RETIRED_ENTRY :]
		kept = oauth.retire(kept, old)
		assert kept == sql_result


def test_a_pending_request_can_be_taken_only_once_even_when_two_read_it(fake):
	frappe, store = fake
	store.put_pending("r1", {"user": "a"}, 600)
	assert frappe.cache.data[b"site|" + b"agent_access_consent:r1"][1] == 600
	assert store.pop_pending("r1") == {"user": "a"}
	assert store.pop_pending("r1") is None
	store.put_pending("r2", {"user": "a"}, 600)
	frappe.cache.delete_result = 0  # the other request deleted the key between our read and our delete
	assert store.pop_pending("r2") is None


def test_the_admin_client_row_carries_its_stored_id_and_its_redirect_rows_in_order(fake):
	frappe, store = fake
	assert store.get_admin_client("aac_x") is None
	frappe.db.values[("Agent Access Client", "aac_x")] = Row(
		name="aac_X", display_name="Bot", loopback=1, owner="boss@example.com"
	)
	frappe.db.lists = ["https://a.example/cb", "https://b.example/cb"]
	row = store.get_admin_client("aac_x")
	assert row == {
		"client_id": "aac_X",
		"name": "Bot",
		"loopback": True,
		"redirect_uris": frappe.db.lists,
		"added_by": "boss@example.com",
	}
	assert "order by idx" in last_sql(frappe)[0] or "order by idx" in frappe.db.statements[-1][0]


def test_codes_are_read_with_the_lock_when_asked_and_old_ones_are_cleaned_when_a_new_one_is_stored(fake):
	frappe, store = fake
	store.put_code("c1", {"code_hash": "h", "expires": 9.0}, now=200000.0)
	assert frappe.inserted == [
		{"doctype": "Agent Access Code", "name": "c1", "code_hash": "h", "expires": 9.0}
	]
	assert "delete from `tabAgent Access Code` where expires < %s" in frappe.db.statements[0][0]
	assert frappe.db.statements[0][1] == 200000.0 - 24 * 60 * 60
	frappe.db.values[("Agent Access Code", "c1")] = Row(used=0, expires="9.5", grant_name=None)
	row = store.get_code("c1", for_update=True)
	assert row["used"] is False and row["expires"] == 9.5 and last_sql(frappe)[-1] is True
	assert store.get_code("missing") is None


def test_grants_are_read_with_numbers_and_flags_converted(fake):
	frappe, store = fake
	frappe.db.values[("Agent Access Grant", "g1")] = Row(
		revoked=1,
		access_expires="5",
		refresh_expires=None,
		last_used="7.5",
		user="u",
		retired_refresh_hashes=None,
	)
	grant = store.get_grant("g1")
	assert (
		grant["revoked"] is True
		and grant["access_expires"] == 5.0
		and grant["refresh_expires"] == 0.0
		and grant["last_used"] == 7.5
	)
	assert store.get_grant("none") is None
	store.create_grant("g2", {"user": "u"})
	assert frappe.inserted[-1] == {"doctype": "Agent Access Grant", "name": "g2", "user": "u"}


def test_revocations_touch_only_what_they_name(fake):
	frappe, store = fake
	store.revoke_grant("g1")
	assert last_sql(frappe) == ("update `tabAgent Access Grant` set revoked = 1 where name = %s", "g1")
	store.revoke_client("aac_x")
	update, delete = frappe.db.statements[-2:]
	assert "where revoked = 0 and client_id = %s" in update[0] and update[1] == "aac_x"
	assert "where client_id = %s" in delete[0] and delete[1] == "aac_x"
	store.revoke_all()
	update, delete = frappe.db.statements[-2:]
	assert "where revoked = 0" in update[0] and delete[0] == "delete from `tabAgent Access Code`"


def test_settings_are_read_as_booleans_and_text(fake):
	frappe, store = fake
	assert store.get_settings() == config.Settings(False, "")
	frappe.db.singles = {"enabled": 1, "public_address": "https://erp.example.com"}
	assert store.get_settings() == config.Settings(True, "https://erp.example.com")


def test_the_policy_is_read_from_the_settings_rows(fake):
	frappe, store = fake
	rows = [("Sales User", "Sales Order", 1, 0), ("Sales User", "Quotation", 1, 1)]
	frappe.db.sql_rows = rows
	frappe.db.lists = ["Sales User"]
	policy = store.get_policy()
	assert policy.connect_roles == frozenset({"Sales User"})
	assert policy.rules == (
		("Sales User", "Sales Order", True, False),
		("Sales User", "Quotation", True, True),
	)
	query = next(s for s in frappe.db.statements if "tabAgent Access Rule" in str(s[0]))
	assert "`read`" in query[0] and query[1] == ("Agent Access Settings", "Agent Access Settings")


def test_a_user_is_allowed_only_when_enabled_and_in_a_connect_role(fake):
	frappe, store = fake
	frappe.db.sql_rows = []
	frappe.db.lists = ["Sales User"]
	frappe.get_roles = lambda user: ["Sales User", "Guest"] if user == "a@example.com" else ["Guest"]
	frappe.db.values[("User", "a@example.com")] = 1
	frappe.db.values[("User", "b@example.com")] = 1
	frappe.db.values[("User", "Administrator")] = 1
	frappe.db.values[("User", "off@example.com")] = 0
	assert store.user_allowed("a@example.com") is True
	assert store.user_allowed("b@example.com") is False  # no connect role
	assert store.user_allowed("off@example.com") is False
	assert store.user_allowed("nobody@example.com") is False
	frappe.get_roles = lambda user: ["Sales User"]
	assert store.user_allowed("Administrator") is False
	assert store.user_allowed("off@example.com") is False  # a disabled user with the right role


def test_the_grant_of_a_code_and_the_redirect_uris_of_all_clients(fake):
	frappe, store = fake
	store.set_code_grant("c1", "g1")
	assert frappe.db.statements[-1] == (
		"set_value",
		("Agent Access Code", "c1", "grant_name", "g1"),
		{"update_modified": False},
	)
	frappe.db.lists = ["https://a.example/cb"]
	assert store.admin_redirect_uris() == ["https://a.example/cb"]


def test_a_pending_request_can_be_looked_at_without_being_taken(fake):
	_, store = fake
	store.put_pending("r1", {"user": "a"}, 600)
	assert store.peek_pending("r1") == {"user": "a"} and store.peek_pending("r1") == {"user": "a"}
	assert store.pop_pending("r1") == {"user": "a"} and store.peek_pending("r1") is None


def test_the_grants_of_a_user_are_the_live_ones_only_with_numbers_converted(fake):
	frappe, store = fake
	frappe.grant_rows = [
		Row(name="g1", client_id="c", scope="agent.read", last_used="5", refresh_expires=None)
	]
	grants = store.grants_of("a@example.com")
	assert grants[0]["last_used"] == 5.0 and grants[0]["refresh_expires"] == 0.0 and grants[0]["name"] == "g1"
	args, kwargs = frappe.get_all_rows[0]
	assert args == ("Agent Access Grant",) and kwargs["filters"] == {"user": "a@example.com", "revoked": 0}


def test_a_counter_adds_in_the_cache_and_sets_its_expiry_once(fake):
	frappe, store = fake
	calls = []
	frappe.cache.incrby = lambda key, amount: (
		calls.append(("incrby", key, amount)) or sum(c[2] for c in calls if c[0] == "incrby")
	)
	frappe.cache.expire = lambda key, ttl: calls.append(("expire", key, ttl))
	assert store.incr("k", 1, 120) == 1
	assert store.incr("k", 1, 120) == 2
	assert store.incr("k", 0, 120) == 2
	assert [c[0] for c in calls].count("expire") == 1 and calls[1] == (
		"expire",
		b"site|agent_access_limit:k",
		120,
	)


def test_log_rows_are_inserted_and_the_retention_setting_is_read(fake):
	frappe, store = fake
	store.add_log({"user": "a", "tool": "t"})
	assert frappe.inserted[-1] == {"doctype": "Agent Access Log", "user": "a", "tool": "t"}
	frappe.db.singles = {"log_retention_days": 30}
	assert store.get_retention_days() == 30


def test_old_log_rows_are_deleted_in_committed_batches_until_a_short_batch(fake):
	frappe, store = fake
	frappe.utils = types.SimpleNamespace(
		add_days=lambda moment, days: ("cutoff", moment, days), now_datetime=lambda: "now"
	)
	frappe.db.rowcounts = [5000, 5000, 120]
	store.delete_logs_older_than(30)
	deletes = [s for s in frappe.db.statements if "delete from `tabAgent Access Log`" in str(s[0])]
	assert len(deletes) == 3 and frappe.db.commits == 3
	assert deletes[0] == (
		"delete from `tabAgent Access Log` where creation < %s limit 5000",
		("cutoff", "now", -30),
	)


def test_the_deletion_run_is_capped_and_a_clean_table_costs_one_statement(fake):
	frappe, store = fake
	frappe.utils = types.SimpleNamespace(add_days=lambda moment, days: "cutoff", now_datetime=lambda: "now")
	frappe.db.rowcount = 5000  # always a full batch
	store.delete_logs_older_than(90)
	assert (
		len([s for s in frappe.db.statements if "delete from" in str(s[0])]) == 200
		and frappe.db.commits == 200
	)
	frappe.db.statements.clear()
	frappe.db.rowcount, frappe.db.commits = 0, 0
	store.delete_logs_older_than(90)
	assert len(frappe.db.statements) == 1 and frappe.db.commits == 1


def test_a_grant_read_from_the_database_carries_its_name(fake):
	frappe, store = fake
	frappe.db.values[("Agent Access Grant", "g9")] = Row(
		revoked=0, access_expires="1", refresh_expires="2", last_used="3"
	)
	assert store.get_grant("g9")["name"] == "g9"


def test_the_full_name_comes_from_frappe(fake):
	frappe, store = fake
	frappe.utils = types.SimpleNamespace(get_fullname=lambda user: "Name of " + user)
	assert store.full_name("a@example.com") == "Name of a@example.com"
