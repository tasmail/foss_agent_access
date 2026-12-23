"""The tools' backend: Frappe's own permission-aware calls, run as the session user (the grant's user, see `auth.py`).

A thin wrapper around Frappe; the rules that narrow what it returns are in `tools.py` and `policy.py` and are tested without
a bench. Frappe's errors become `ToolError`s with fixed messages so that nothing internal reaches the assistant.
"""

import functools
from html import escape

import frappe

from foss_agent_access.tools import ToolError


def _guarded(function):
	@functools.wraps(function)
	def wrapper(*args, **kwargs):
		try:
			return function(*args, **kwargs)
		except ToolError:
			raise
		except frappe.PermissionError:
			frappe.db.rollback()
			raise ToolError("Not permitted") from None
		except frappe.DoesNotExistError:
			frappe.db.rollback()
			raise ToolError("Not found") from None
		except frappe.ValidationError:
			frappe.db.rollback()
			raise ToolError(
				"The request is not valid"
			) from None  # never Frappe's own text: it can name hidden fields
		except Exception as error:  # noqa: BLE001 - fail closed with a fixed message
			frappe.db.rollback()
			if (
				type(error).__module__.split(".")[0] != "frappe"
			):  # Frappe's own errors are not worth an Error Log row
				frappe.log_error(title="Agent Access tool error")
			raise ToolError("The request could not be completed") from None

	return wrapper


# MariaDB data errors: an incorrect date or number, a value out of range, an incorrect string, a value too long.
DATA_ERRORS = (1264, 1265, 1292, 1366, 1406)


def _client_input_error(error):
	"""A value the assistant sent that cannot be stored: its mistake, not a fault of the site, so no Error Log row."""
	if isinstance(error, (ValueError, TypeError, OverflowError)):
		return True
	# the driver is PyMySQL on Frappe 15 and mysqlclient (`MySQLdb`) on Frappe 16
	driver = type(error).__module__.startswith(("pymysql", "MySQLdb"))
	return driver and bool(error.args) and error.args[0] in DATA_ERRORS


DRAFT_FAILED = "The draft could not be created. Check that every required field has a valid value."


def child_fields(child, parent):
	"""The fields of a child type that the user may read, and which of them they may write."""
	meta = frappe.get_meta(child)
	read = meta.get_permlevel_access("read", parenttype=parent)
	write = meta.get_permlevel_access("write", parenttype=parent)
	return [
		{
			"fieldname": c.fieldname,
			"fieldtype": c.fieldtype,
			"options": c.options if c.fieldtype in ("Link", "Dynamic Link") else None,
			"writable": c.permlevel in write and not c.read_only,
		}
		for c in meta.fields
		if c.permlevel in read
	]


class FrappeBackend:
	def __init__(self, label=""):
		self.label = label  # the assistant's name, written on the drafts it makes

	@_guarded
	def list_doctypes(self):
		names = frappe.get_user().get_can_read()
		return frappe.get_all(
			"DocType",
			filters={"name": ["in", names]},
			fields=["name", "module", "issingle", "istable"],
			limit_page_length=0,
		)

	@_guarded
	def doctype_info(self, doctype):
		if not frappe.db.exists("DocType", doctype) or not frappe.has_permission(doctype, "read"):
			return None
		meta = frappe.get_meta(doctype)
		levels = meta.get_permlevel_access("read")
		write_levels = meta.get_permlevel_access("write")
		return {
			"name": meta.name,
			"module": meta.module,
			"issingle": bool(meta.issingle),
			"istable": bool(meta.istable),
			"is_submittable": bool(meta.is_submittable),
			"child_fields": {
				df.options: child_fields(df.options, meta.name)
				for df in meta.fields
				if df.fieldtype in ("Table", "Table MultiSelect") and df.permlevel in levels
			},
			"fields": [
				{
					"fieldname": df.fieldname,
					"label": df.label,
					"fieldtype": df.fieldtype,
					"options": df.options
					if df.fieldtype in ("Link", "Select", "Dynamic Link", "Table", "Table MultiSelect")
					else None,
					"reqd": df.reqd,
					"in_list_view": df.in_list_view,
					"writable": df.permlevel in write_levels and not df.read_only,
				}
				for df in meta.fields
				if df.permlevel in levels
			],
		}

	@_guarded
	def get_list(self, doctype, fields, filters, order_by, limit, start):
		return frappe.get_list(
			doctype,
			fields=fields,
			filters=filters,
			order_by=order_by,
			limit_start=start,
			limit_page_length=limit,
		)

	@_guarded
	def get_doc(self, doctype, name):
		doc = frappe.get_doc(doctype, name)
		doc.check_permission("read")
		doc.apply_fieldlevel_read_permissions()
		return doc.as_dict(convert_dates_to_str=True)

	@_guarded
	def draft_blockers(self, doctype):
		"""What on this site would act when a draft of the type is inserted (checked at every call, plan 6.2). A Submit or
		Cancel notification never fires on a draft. A Value Change one does not fire on a plain insert; a controller whose
		after_insert saves the document again can fire it (e.g. Asset Shift Allocation), a known gap kept so that stock
		types such as Material Request stay draftable."""
		found = []
		exists = frappe.db.exists
		after_save_events = ["New", "Save", "Method", "Custom", "Days After", "Days Before"]
		if exists(
			"Notification", {"document_type": doctype, "enabled": 1, "event": ["in", after_save_events]}
		):
			found.append("a notification")
		if exists(
			"Webhook",
			{
				"webhook_doctype": doctype,
				"enabled": 1,
				"webhook_docevent": [
					"not in",
					["on_submit", "on_cancel", "on_update_after_submit", "on_trash"],
				],
			},
		):
			found.append("a webhook")
		if exists("Assignment Rule", {"document_type": doctype, "disabled": 0}):
			found.append("an assignment rule")
		if exists(
			"Server Script", {"script_type": "DocType Event", "reference_doctype": doctype, "disabled": 0}
		):
			found.append("a server script")
		if exists("Workflow", {"document_type": doctype, "is_active": 1}):
			found.append("a workflow")
		if exists("Energy Point Rule", {"reference_doctype": doctype, "enabled": 1}):
			found.append("an energy point rule")
		if exists("Milestone Tracker", {"document_type": doctype, "disabled": 0}):
			found.append("a milestone tracker")
		return found

	@_guarded
	def links_readable(self, links):
		"""Whether the user may read every linked document: Frappe's own link check does not ask. A missing document and
		an unreadable one are the same answer, so that this cannot be used to find out what exists."""
		return all(
			frappe.db.exists(doctype, {"name": name})  # a dict: `exists(x, x)` is always true for a name
			and frappe.has_permission(doctype, "read", doc=name)
			for doctype, name in links
		)

	def create_draft(self, doctype, values):
		"""Insert as the session user, through the normal permission path; always docstatus 0, marked as the assistant's."""
		try:
			doc = frappe.new_doc(doctype)
			doc.update(values)
			doc.docstatus = 0
			doc.insert()
			doc.add_comment(
				"Info",
				f"Prepared by an AI assistant ({escape(self.label or 'unknown')}) on behalf of "
				f"{escape(frappe.session.user)}. Please review.",
			)
			return {"name": doc.name}
		except frappe.PermissionError:
			frappe.db.rollback()
			raise ToolError("Not permitted") from None
		except Exception as error:  # noqa: BLE001 - one answer for every failure, whatever Frappe says
			frappe.db.rollback()
			if not _client_input_error(error) and type(error).__module__.split(".")[0] != "frappe":
				frappe.log_error(title="Agent Access tool error")
			raise ToolError(DRAFT_FAILED) from None
