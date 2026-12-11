"""The tools' backend: Frappe's own permission-aware calls, run as the session user (the grant's user, see `auth.py`).

A thin wrapper around Frappe; the rules that narrow what it returns are in `tools.py` and `policy.py` and are tested without
a bench. Frappe's errors become `ToolError`s with fixed messages so that nothing internal reaches the assistant.
"""

import functools

import frappe
from frappe.utils import strip_html_tags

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
		except frappe.ValidationError as error:
			frappe.db.rollback()
			raise ToolError(strip_html_tags(str(error))[:300] or "The document is not valid") from None
		except Exception:  # noqa: BLE001 - fail closed with a fixed message
			frappe.db.rollback()
			frappe.log_error(title="Agent Access tool error")
			raise ToolError("The request could not be completed") from None

	return wrapper


class FrappeBackend:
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
				df.options: [
					{"fieldname": c.fieldname, "fieldtype": c.fieldtype}
					for c in frappe.get_meta(df.options).fields
					if c.permlevel
					in frappe.get_meta(df.options).get_permlevel_access("read", parenttype=meta.name)
				]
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
		"""What on this site would act when a draft of the type is inserted (checked at every call, plan 6.2)."""
		found = []
		exists = frappe.db.exists
		after_save_events = ["New", "Save", "Value Change", "Method", "Custom"]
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
		return found

	@_guarded
	def create_draft(self, doctype, values):
		"""Insert as the session user, through the normal permission path; always docstatus 0."""
		doc = frappe.new_doc(doctype)
		doc.update(values)
		doc.docstatus = 0
		doc.insert()
		return {"name": doc.name}
