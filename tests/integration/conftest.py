"""Integration tests: the real backend, store and DocTypes on a bench with MariaDB and Redis.

Run from a bench: `FAA_SITE=test_site FAA_SITES_PATH=<bench>/sites python -m pytest tests/integration`. They create their own
document types, roles, users and documents on the site (names start with `Faa`/`faa`) and are meant for a throwaway site.
"""

import os

import frappe
import pytest

SITE = os.environ.get("FAA_SITE", "test_site")
SITES_PATH = os.environ.get("FAA_SITES_PATH", ".")
PUBLIC = "https://erp.example.com"

ROLES = ("Faa User", "Faa Owner", "Faa Manager")
USERS = {
	"alice": ("alice@faa.test", ["Faa User"]),  # has a user permission on customer C1
	"bob": ("bob@faa.test", ["Faa User"]),
	"olive": ("olive@faa.test", ["Faa Owner"]),  # reads only the documents she owns (if_owner)
	"mia": ("mia@faa.test", ["Faa Manager"]),  # may read the permlevel 1 field
	"nobody": ("nobody@faa.test", []),
}


def connect():
	frappe.init(site=SITE, sites_path=SITES_PATH)
	frappe.connect()
	# The address `get_url()` gives, as on a production site served over https: the issuer of the tests.
	frappe.local.conf.host_name = PUBLIC
	frappe.local.conf.restart_supervisor_on_update = 1


def build_world():
	"""Document types, roles, users and documents; idempotent so that a rerun on the same site works."""
	frappe.set_user("Administrator")
	for role in ROLES:
		if not frappe.db.exists("Role", role):
			frappe.get_doc({"doctype": "Role", "role_name": role, "desk_access": 1}).insert()
	if not frappe.db.exists("DocType", "Faa Customer"):
		frappe.get_doc(
			{
				"doctype": "DocType",
				"name": "Faa Customer",
				"module": "Desk",
				"custom": 1,
				"autoname": "field:title",
				"fields": [
					{"fieldname": "title", "fieldtype": "Data", "label": "Title", "unique": 1, "reqd": 1}
				],
				"permissions": [{"role": r, "read": 1, "write": 0, "create": 0, "delete": 0} for r in ROLES],
			}
		).insert()
	if not frappe.db.exists("DocType", "Faa Secret"):
		frappe.get_doc(
			{
				"doctype": "DocType",
				"name": "Faa Secret",
				"module": "Desk",
				"custom": 1,
				"autoname": "field:title",
				"fields": [
					{"fieldname": "title", "fieldtype": "Data", "label": "Title", "unique": 1, "reqd": 1},
					{"fieldname": "note", "fieldtype": "Data", "label": "Note"},
				],
				"permissions": [{"role": "System Manager", "read": 1, "write": 1, "create": 1, "delete": 0}],
			}
		).insert()
	if not frappe.db.exists("Faa Secret", "L1"):
		frappe.get_doc({"doctype": "Faa Secret", "title": "L1", "note": "SECRET-NOTE-L1"}).insert()
	if not frappe.db.exists("DocType", "Faa Order Item"):
		frappe.get_doc(
			{
				"doctype": "DocType",
				"name": "Faa Order Item",
				"module": "Desk",
				"custom": 1,
				"istable": 1,
				"fields": [
					{"fieldname": "item", "fieldtype": "Data", "label": "Item"},
					{"fieldname": "qty", "fieldtype": "Int", "label": "Qty"},
					{"fieldname": "child_pw", "fieldtype": "Password", "label": "Child secret"},
					{
						"fieldname": "child_conf",
						"fieldtype": "Data",
						"label": "Child confidential",
						"permlevel": 1,
					},
					{"fieldname": "ro_calc", "fieldtype": "Data", "label": "Computed", "read_only": 1},
					{"fieldname": "att", "fieldtype": "Attach", "label": "File"},
				],
			}
		).insert()
	if not frappe.db.exists("DocType", "Faa Order"):
		frappe.get_doc(
			{
				"doctype": "DocType",
				"name": "Faa Order",
				"module": "Desk",
				"custom": 1,
				"autoname": "hash",
				"is_submittable": 1,
				"fields": [
					{
						"fieldname": "customer",
						"fieldtype": "Link",
						"label": "Customer",
						"options": "Faa Customer",
					},
					{"fieldname": "amount", "fieldtype": "Currency", "label": "Amount"},
					{"fieldname": "secret", "fieldtype": "Password", "label": "Secret"},
					{"fieldname": "api_key", "fieldtype": "Data", "label": "API key"},
					{
						"fieldname": "confidential",
						"fieldtype": "Data",
						"label": "Confidential",
						"permlevel": 1,
					},
					{
						"fieldname": "items",
						"fieldtype": "Table",
						"label": "Items",
						"options": "Faa Order Item",
					},
					{"fieldname": "ro_total", "fieldtype": "Data", "label": "Computed total", "read_only": 1},
					{"fieldname": "code", "fieldtype": "Data", "label": "Code", "unique": 1},
					{"fieldname": "due", "fieldtype": "Date", "label": "Due"},
					{"fieldname": "linked", "fieldtype": "Link", "label": "Linked", "options": "Faa Secret"},
					{
						"fieldname": "linked_note",
						"fieldtype": "Data",
						"label": "Linked note",
						"fetch_from": "linked.note",
					},
					{"fieldname": "user_link", "fieldtype": "Link", "label": "User link", "options": "User"},
					{
						"fieldname": "party_type",
						"fieldtype": "Link",
						"label": "Party type",
						"options": "DocType",
					},
					{
						"fieldname": "party",
						"fieldtype": "Dynamic Link",
						"label": "Party",
						"options": "party_type",
					},
				],
				"permissions": [
					{"role": "Faa User", "read": 1, "write": 1, "create": 1, "delete": 0, "submit": 1},
					{
						"role": "Faa Owner",
						"read": 1,
						"write": 1,
						"create": 0,
						"delete": 0,
						"if_owner": 1,
					},  # may write what she owns, may not create
					{"role": "Faa Manager", "read": 1, "write": 1, "create": 1, "delete": 0},
					{"role": "Faa Manager", "read": 1, "write": 0, "create": 0, "delete": 0, "permlevel": 1},
				],
			}
		).insert()
	for name in ("C1", "C2"):
		if not frappe.db.exists("Faa Customer", name):
			frappe.get_doc({"doctype": "Faa Customer", "title": name}).insert()
	for email, roles in USERS.values():
		if not frappe.db.exists("User", email):
			user = frappe.get_doc(
				{
					"doctype": "User",
					"email": email,
					"first_name": email.split("@")[0],
					"send_welcome_email": 0,
					"enabled": 1,
					"roles": [{"role": r} for r in roles],
				}
			)
			user.flags.no_welcome_mail = True
			user.insert()
	if not frappe.db.exists("User Permission", {"user": USERS["alice"][0], "allow": "Faa Customer"}):
		frappe.get_doc(
			{
				"doctype": "User Permission",
				"user": USERS["alice"][0],
				"allow": "Faa Customer",
				"for_value": "C1",
			}
		).insert()
	if not frappe.db.exists("Faa Order", {"amount": 101}):
		for amount, customer, owner in (
			(101, "C1", "alice"),
			(102, "C1", "bob"),
			(103, "C2", "bob"),
			(104, "C2", "olive"),
		):
			doc = frappe.get_doc(
				{
					"doctype": "Faa Order",
					"customer": customer,
					"amount": amount,
					"secret": f"top-secret-{amount}",
					"api_key": f"API-KEY-VALUE-{amount}",
					"confidential": f"for-managers-{amount}",
					"items": [
						{
							"item": "A",
							"qty": 1,
							"child_pw": "child-secret",
							"child_conf": "child-for-managers",
						},
						{"item": "B", "qty": 2},
					],
				}
			).insert()
			frappe.db.set_value("Faa Order", doc.name, "owner", USERS[owner][0], update_modified=False)
	frappe.db.commit()


@pytest.fixture(scope="session", autouse=True)
def world():
	connect()
	build_world()
	yield
	frappe.destroy()


@pytest.fixture(autouse=True)
def clean():
	frappe.set_user("Administrator")
	yield
	frappe.db.rollback()
	frappe.set_user("Administrator")
