"""An in-memory stand-in for `foss_agent_access.store.FrappeStore`, so the logic runs without a bench."""

from foss_agent_access.config import Settings
from foss_agent_access.oauth import retire


class FakeStore:
	"""Rows are plain dicts, as the real store returns them."""

	def __init__(self, enabled=True, public_address="https://erp.example.com"):
		self.settings = Settings(enabled, public_address)
		self.admin_clients = {}
		self.pending, self.codes, self.grants = {}, {}, {}
		self.counters, self.logs, self.deleted_before, self.retention_days = {}, [], None, None
		self.ttls = {}
		self.disabled_users = set()
		self.full_names = {}
		self.before_rotate = None  # a callable run between the read and the swap: a concurrent request

	def get_settings(self):
		return self.settings

	def get_admin_client(self, client_id):
		"""Like MariaDB: the lookup ignores case and trailing spaces, and the row carries its stored name."""
		wanted = client_id.rstrip(" ").casefold()
		for stored, row in self.admin_clients.items():
			if stored.casefold() == wanted:
				return {**row, "client_id": stored}
		return None

	def admin_redirect_uris(self):
		return [uri for row in self.admin_clients.values() for uri in row["redirect_uris"]]

	def add_admin_client(self, client_id, name, redirect_uris, loopback=False, added_by="admin@example.com"):
		self.admin_clients[client_id] = {
			"name": name,
			"redirect_uris": list(redirect_uris),
			"loopback": loopback,
			"added_by": added_by,
		}

	def incr(self, key, amount, ttl):
		self.ttls[key] = ttl
		self.counters[key] = self.counters.get(key, 0) + amount
		return self.counters[key]

	def add_log(self, entry):
		self.logs.append(entry)

	def get_retention_days(self):
		return self.retention_days

	def delete_logs_older_than(self, days):
		self.deleted_before = days

	def put_pending(self, request_id, data, ttl):
		self.pending[request_id] = dict(data)

	def peek_pending(self, request_id):
		return self.pending.get(request_id)

	def grants_of(self, user):
		return [
			{"name": name, **row}
			for name, row in self.grants.items()
			if row["user"] == user and not row["revoked"]
		]

	def pop_pending(self, request_id):
		return self.pending.pop(request_id, None)

	def put_code(self, ident, data, now):
		self.codes[ident] = {"used": False, "grant_name": None, **data}

	def get_code(self, ident, for_update=False):
		row = self.codes.get(ident)
		return dict(row) if row else None

	def claim_code(self, ident):
		if self.codes[ident]["used"]:
			return False
		self.codes[ident]["used"] = True
		return True

	def set_code_grant(self, ident, grant_name):
		self.codes[ident]["grant_name"] = grant_name

	def create_grant(self, grant_name, data):
		self.grants[grant_name] = {"revoked": False, "retired_refresh_hashes": "", **data}

	def get_grant(self, grant_name):
		row = self.grants.get(grant_name)
		return {**row, "name": grant_name} if row else None

	def rotate_refresh(self, grant_name, old_hash, access_hash, access_expires, refresh_hash, now):
		if self.before_rotate:
			self.before_rotate()
		row = self.grants[grant_name]
		if row["revoked"] or row["refresh_token_hash"] != old_hash:
			return False
		row.update(
			access_token_hash=access_hash,
			access_expires=access_expires,
			refresh_token_hash=refresh_hash,
			last_used=now,
			retired_refresh_hashes=retire(row["retired_refresh_hashes"], old_hash),
		)
		return True

	def revoke_grant(self, grant_name):
		self.grants[grant_name]["revoked"] = True

	def full_name(self, user):
		return self.full_names.get(user, user)

	def user_allowed(self, user):
		return user not in self.disabled_users


def field(fieldname, fieldtype="Data", **extra):
	return {"fieldname": fieldname, "label": fieldname.title(), "fieldtype": fieldtype, **extra}


def doctype(name, fields, module="Selling", **extra):
	return {"name": name, "module": module, "issingle": False, "istable": False, "fields": fields, **extra}


class FakeBackend:
	"""What `frappe_backend.FrappeBackend` answers, from dicts; records every call that reaches the database."""

	def __init__(self, doctypes=(), rows=None, docs=None, blockers=None):
		self.blockers = blockers or {}
		self.labels, self.unreadable = [], set()
		self.doctypes = {d["name"]: d for d in doctypes}
		self.rows = rows or {}
		self.docs = docs or {}
		self.calls = []

	def list_doctypes(self):
		return [{k: d[k] for k in ("name", "module", "issingle", "istable")} for d in self.doctypes.values()]

	def doctype_info(self, name):
		return self.doctypes.get(name)

	def get_list(self, doctype, fields, filters, order_by, limit, start):
		self.calls.append((doctype, fields, filters, order_by, limit, start))
		rows = self.rows.get(doctype, [])
		return [{f: row.get(f) for f in fields} for row in rows][start : start + limit]

	def get_doc(self, doctype, name):
		self.calls.append(("get_doc", doctype, name))
		return dict(self.docs[(doctype, name)])

	def draft_blockers(self, doctype):
		self.calls.append(("draft_blockers", doctype))
		return list(self.blockers.get(doctype, []))

	def create_draft(self, doctype, values, label=""):
		self.calls.append(("create_draft", doctype, values))
		self.labels.append(label)
		return {"name": f"{doctype}-0001"}

	def links_readable(self, links):
		self.calls.append(("links_readable", tuple(links)))
		return not any(link in self.unreadable for link in links)


def open_access(
	*doctypes, drafts=(), scopes=("agent.read", "agent.draft"), roles=("Sales User",), label="Test Assistant"
):
	"""An `Access` whose policy opens the given types for reading and the `drafts` types for drafting."""
	from foss_agent_access.policy import Access, Policy

	rules = tuple(("Sales User", name, True, name in drafts) for name in doctypes)
	return Access(Policy(frozenset({"Sales User"}), rules), frozenset(roles), frozenset(scopes), label)
