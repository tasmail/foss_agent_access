"""Install and uninstall hooks."""

import frappe

from foss_agent_access.store import FrappeStore


def before_uninstall():
	"""Revoke every grant and drop the pending codes before the app's tables go."""
	FrappeStore().revoke_all()
	remove_dock()


def remove_dock():
	"""Drop the app's `Dock` (Frappe 16 only) and every dock row that names its module."""
	if not frappe.db.exists("DocType", "Dock"):
		return
	from frappe.desk.doctype.dock.dock import remove_sidebar_rows

	for name in frappe.get_all("Dock", filters={"app": "foss_agent_access"}, pluck="name"):
		frappe.delete_doc("Dock", name, ignore_permissions=True, force=True)
	remove_sidebar_rows("Agent Access")
