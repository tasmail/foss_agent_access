"""The OAuth store on a real database: the flow end to end, the race guards, the switch-off and the DocType import."""

import json
import threading
from urllib.parse import parse_qs, urlsplit

import frappe
import pytest

from foss_agent_access import clients, oauth, tokens
from foss_agent_access.store import FrappeStore
from tests.integration.conftest import connect
from tests.integration.helpers import PUBLIC, email, enable_module

REDIRECT = "https://assistant.example/callback"
OLD_DOCTYPES = ("Agent Access Rule", "Agent Access Role", "Agent Access Redirect URI")
RESOURCE = PUBLIC + "/api/method/foss_agent_access.mcp.handle"
DOCTYPES = ("Agent Access Settings", "Agent Access Client", "Agent Access Grant", "Agent Access Code")


def q(**params):
	return {name: [value] for name, value in params.items()}


@pytest.fixture
def client():
	"""A client registered as an assistant registers itself, committed so that other connections see it; removed
	afterwards (which ends its grants)."""
	enable_module()
	body = json.dumps({"client_name": "Faa Test", "redirect_uris": [REDIRECT]}).encode()
	client_id = json.loads(clients.register(body, FrappeStore()).body)["client_id"]
	frappe.db.commit()
	yield client_id
	frappe.set_user("Administrator")
	frappe.delete_doc("Agent Access Client", client_id, force=True)
	frappe.db.sql("delete from `tabAgent Access Grant`")
	frappe.db.sql("delete from `tabAgent Access Code`")
	frappe.db.commit()


def make_code(client_id, user="alice"):
	"""Authorize and approve as the user; returns (code, verifier)."""
	verifier = tokens.new_id() + tokens.new_id()
	challenge = tokens.s256(verifier)
	store = FrappeStore()
	consent = oauth.begin_authorization(
		q(
			client_id=client_id,
			redirect_uri=REDIRECT,
			response_type="code",
			code_challenge=challenge,
			code_challenge_method="S256",
			resource=RESOURCE,
			state="s",
		),
		email(user),
		store,
	)
	assert isinstance(consent, oauth.Consent), getattr(consent, "body", consent)
	reply = oauth.decide(q(request_id=consent.request_id, decision="approve"), email(user), store)
	assert reply.status == 303, reply.body
	frappe.db.commit()
	return parse_qs(urlsplit(reply.headers["Location"]).query)["code"][0], verifier


def token_form(client_id, code, verifier):
	return q(
		grant_type="authorization_code",
		code=code,
		code_verifier=verifier,
		client_id=client_id,
		redirect_uri=REDIRECT,
	)


def in_thread(function, results, barrier):
	"""Run `function` with its own Frappe connection, as a request of its own would, and commit like a request does."""
	connect()
	try:
		barrier.wait(timeout=30)
		results.append(function())
		frappe.db.commit()
	finally:
		frappe.destroy()


def race(function):
	results, barrier = [], threading.Barrier(2)
	threads = [threading.Thread(target=in_thread, args=(function, results, barrier)) for _ in range(2)]
	for thread in threads:
		thread.start()
	for thread in threads:
		thread.join(timeout=60)
	assert len(results) == 2
	return results


def grant_rows():
	frappe.db.rollback()  # a fresh snapshot
	return frappe.get_all("Agent Access Grant", fields=["name", "revoked"])


def test_the_flow_end_to_end_on_the_real_store(client):
	store = FrappeStore()
	code, verifier = make_code(client)
	reply = oauth.token(token_form(client, code, verifier), store)
	data = json.loads(reply.body)
	assert reply.status == 200 and data["token_type"] == "Bearer"
	frappe.db.commit()
	grant = oauth.authenticate(data["access_token"], store, PUBLIC)
	assert grant and grant["user"] == email("alice")
	assert data["access_token"] not in str(
		frappe.get_all("Agent Access Grant", fields=["*"])
	)  # only hashes are stored
	again = oauth.token(token_form(client, code, verifier), store)  # a second use of the code
	frappe.db.commit()
	assert again.status == 400 and oauth.authenticate(data["access_token"], store, PUBLIC) is None
	assert [r["revoked"] for r in grant_rows()] == [1]


def test_a_refresh_rotates_and_the_old_token_revokes_the_grant(client):
	store = FrappeStore()
	code, verifier = make_code(client)
	first = json.loads(oauth.token(token_form(client, code, verifier), store).body)
	frappe.db.commit()
	form = q(grant_type="refresh_token", refresh_token=first["refresh_token"], client_id=client)
	second = oauth.token(form, store)
	frappe.db.commit()
	assert second.status == 200
	reuse = oauth.token(form, store)
	frappe.db.commit()
	assert reuse.status == 400 and [r["revoked"] for r in grant_rows()] == [1]


def test_two_concurrent_redemptions_of_one_code_give_one_success_and_revoke_the_grant(client):
	code, verifier = make_code(client)
	results = race(lambda: oauth.token(token_form(client, code, verifier), FrappeStore()).status)
	assert sorted(results) == [200, 400]
	assert [r["revoked"] for r in grant_rows()] == [1]


def test_two_concurrent_refreshes_with_one_token_give_one_success_and_revoke_the_grant(client):
	code, verifier = make_code(client)
	first = json.loads(oauth.token(token_form(client, code, verifier), FrappeStore()).body)
	frappe.db.commit()
	form = q(grant_type="refresh_token", refresh_token=first["refresh_token"], client_id=client)
	results = race(lambda: oauth.token(form, FrappeStore()).status)
	assert sorted(results) == [200, 400]
	assert [r["revoked"] for r in grant_rows()] == [1]


def test_switching_the_module_off_revokes_every_grant_and_drops_the_codes(client):
	store = FrappeStore()
	code, verifier = make_code(client)
	data = json.loads(oauth.token(token_form(client, code, verifier), store).body)
	make_code(client)  # a pending code
	frappe.db.commit()
	settings = frappe.get_doc("Agent Access Settings")
	settings.disabled = 1
	settings.save()
	frappe.db.commit()
	assert [r["revoked"] for r in grant_rows()] == [1]
	assert frappe.db.count("Agent Access Code") == 0
	assert oauth.authenticate(data["access_token"], store, PUBLIC) is None
	enable_module()


def old_doctype(name, **extra):
	if not frappe.db.exists("DocType", name):
		frappe.get_doc(
			{
				"doctype": "DocType",
				"name": name,
				"module": "Desk",
				"custom": 1,
				"fields": [{"fieldname": "note", "fieldtype": "Data", "label": "Note"}],
				"permissions": [{"role": "System Manager", "read": 1}],
				**extra,
			}
		).insert()


def test_the_patch_removes_the_old_schema_and_keeps_the_connections(client):
	from foss_agent_access.patches import drop_removed_doctypes

	old_doctype("Agent Access Rule")
	old_doctype("Agent Access Role")
	uri_field = {"fieldname": "uri", "fieldtype": "Small Text", "label": "URI"}
	old_doctype("Agent Access Redirect URI", istable=1, fields=[uri_field], permissions=[])
	for field, value in (("enabled", "1"), ("public_address", "https://old.example")):
		frappe.db.sql(
			"insert into `tabSingles` (doctype, field, value) values ('Agent Access Settings', %s, %s)",
			(field, value),
		)
	# A client an administrator added: its redirect URIs in the old child table, its name unique.
	frappe.db.sql("delete from `tabAgent Access Client` where name != %s", client)
	frappe.get_doc(
		{"doctype": "Agent Access Client", "name": "aac_faaold", "display_name": "Faa Old"}
	).insert(ignore_permissions=True)
	for idx, uri in enumerate((REDIRECT, "http://127.0.0.1/cb"), 1):
		row = {"parent": "aac_faaold", "parenttype": "Agent Access Client", "parentfield": "redirect_uris"}
		frappe.get_doc({"doctype": "Agent Access Redirect URI", "uri": uri, "idx": idx, **row}).db_insert()
	if not frappe.db.sql("show index from `tabAgent Access Client` where Key_name = 'display_name'"):
		frappe.db.sql_ddl("alter table `tabAgent Access Client` add unique index display_name (display_name)")
	data = json.loads(oauth.token(token_form(client, *make_code(client)), FrappeStore()).body)
	frappe.db.commit()
	drop_removed_doctypes.execute()
	drop_removed_doctypes.execute()  # a second run finds nothing to do
	frappe.db.commit()
	assert not [name for name in OLD_DOCTYPES if frappe.db.exists("DocType", name)]
	assert not frappe.db.sql(
		"select field from `tabSingles` where doctype='Agent Access Settings' and field in ('enabled', 'public_address')"
	)
	assert oauth.authenticate(data["access_token"], FrappeStore(), PUBLIC)
	old = clients.find_client("aac_faaold", FrappeStore())
	assert old.redirect_uris == (REDIRECT, "http://127.0.0.1/cb")
	body = json.dumps({"client_name": "Faa Old", "redirect_uris": [REDIRECT]}).encode()
	assert [clients.register(body, FrappeStore()).status for _ in range(2)] == [201, 201]
	frappe.db.sql("delete from `tabAgent Access Client` where name != %s", client)
	frappe.db.commit()


def test_clients_without_a_live_connection_are_deleted_to_make_room(client):
	store = FrappeStore()
	oauth.token(token_form(client, *make_code(client)), store)  # the fixture's client has a live grant
	for name in ("aac_faanew", "aac_faaunused", "aac_faaday", "aac_faarevoked"):
		store.add_client(name, "Faa", [REDIRECT])
	row = {"doctype": "Agent Access Grant", "user": email("alice"), "revoked": 1}
	frappe.get_doc({**row, "name": "faarevoked0001", "client_id": "aac_faarevoked"}).insert(
		ignore_permissions=True
	)
	ago = lambda days: frappe.utils.add_days(frappe.utils.now_datetime(), -days)
	for name, days in ((client, 31), ("aac_faaunused", 31), ("aac_faaday", 2), ("aac_faarevoked", 2)):
		frappe.db.sql("update `tabAgent Access Client` set creation = %s where name = %s", (ago(days), name))
	store.delete_unused_clients(__import__("time").time())
	frappe.db.commit()
	left = set(frappe.db.sql_list("select name from `tabAgent Access Client` where name like %s", "aac_faa%"))
	assert frappe.db.exists("Agent Access Client", client)
	assert left == {"aac_faanew", "aac_faarevoked"}  # never used: a day; used once: 30 days
	frappe.db.sql("delete from `tabAgent Access Client` where name like 'aac_faa%%'")
	frappe.db.commit()


def test_the_document_types_were_imported():
	for name in DOCTYPES:
		assert frappe.db.exists("DocType", name), name
	assert frappe.db.has_column("Agent Access Grant", "refresh_token_hash")
	assert frappe.db.has_column("Agent Access Code", "grant_name")
	assert frappe.get_meta("Agent Access Settings").issingle
	assert {df.fieldname for df in frappe.get_meta("Agent Access Client").fields} == {
		"display_name",
		"redirect_uris",
	}


def test_prompt_naming_keeps_a_preset_name(client):
	doc = frappe.get_doc(
		{
			"doctype": "Agent Access Grant",
			"name": "faapreset0001",
			"user": email("alice"),
			"client_id": client,
		}
	).insert(ignore_permissions=True)
	assert doc.name == "faapreset0001" and frappe.db.exists("Agent Access Grant", "faapreset0001")


def test_a_rowcount_after_an_update_counts_the_changed_rows(client):
	store = FrappeStore()
	code, _ = make_code(client)
	ident = tokens.parse(code, tokens.CODE)
	assert store.claim_code(ident) is True and store.claim_code(ident) is False
	assert store.claim_code("0" * 32) is False


def test_deleting_a_client_ends_its_connections(client):
	store = FrappeStore()
	code, verifier = make_code(client)
	data = json.loads(oauth.token(token_form(client, code, verifier), store).body)
	frappe.db.commit()
	frappe.delete_doc("Agent Access Client", client, force=True)
	frappe.db.commit()
	assert [r["revoked"] for r in grant_rows()] == [1]
	assert oauth.authenticate(data["access_token"], store, PUBLIC) is None
