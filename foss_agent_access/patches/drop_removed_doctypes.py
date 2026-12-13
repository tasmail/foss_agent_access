import frappe

OLD_SETTINGS = ("enabled", "public_address", "log_retention_days")


def execute():
	"""Remove what earlier versions had: the policy tables and the old settings values. Safe when they are absent."""
	for doctype in ("Agent Access Rule", "Agent Access Role"):
		frappe.delete_doc("DocType", doctype, ignore_missing=True, force=True)
	frappe.db.delete("Singles", {"doctype": "Agent Access Settings", "field": ("in", OLD_SETTINGS)})
