import frappe

OLD_SETTINGS = ("enabled", "public_address", "log_retention_days")
CLIENT = "tabAgent Access Client"


def execute():
	"""Remove what earlier versions had: the policy and redirect URI tables and the old settings values. A client added
	by hand keeps its id, its grants and its redirect URIs (moved into its own field). Safe to run again."""
	if frappe.db.table_exists("Agent Access Redirect URI"):
		rows = frappe.db.sql(
			"select parent, uri from `tabAgent Access Redirect URI` where parenttype = 'Agent Access Client'"
			" order by parent, idx"
		)
		uris = {}
		for parent, uri in rows:
			uris.setdefault(parent, []).append(uri)
		for parent, values in uris.items():
			frappe.db.sql(
				f"update `{CLIENT}` set redirect_uris = %s where name = %s and ifnull(redirect_uris, '') = ''",
				("\n".join(values), parent),
			)
	# The name was unique when an administrator chose it; an assistant's own name need not be.
	for index in frappe.db.sql(
		f"show index from `{CLIENT}` where Column_name = 'display_name' and Non_unique = 0", as_dict=True
	):
		frappe.db.sql_ddl(f"alter table `{CLIENT}` drop index `{index.Key_name}`")
	for doctype in ("Agent Access Rule", "Agent Access Role", "Agent Access Redirect URI"):
		frappe.delete_doc("DocType", doctype, ignore_missing=True, force=True)
	frappe.db.delete("Singles", {"doctype": "Agent Access Settings", "field": ("in", OLD_SETTINGS)})
