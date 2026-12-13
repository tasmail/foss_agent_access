import frappe

OLD_SETTINGS = ("enabled", "public_address", "log_retention_days")


def execute():
	"""Remove what earlier versions had: the policy and redirect URI tables and the old settings values (safe when absent)."""
	for doctype in ("Agent Access Rule", "Agent Access Role", "Agent Access Redirect URI"):
		frappe.delete_doc("DocType", doctype, ignore_missing=True, force=True)
	frappe.db.delete("Singles", {"doctype": "Agent Access Settings", "field": ("in", OLD_SETTINGS)})
