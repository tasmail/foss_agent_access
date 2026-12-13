import frappe
from frappe.model.document import Document
from frappe.query_builder import Interval
from frappe.query_builder.functions import Now


class AgentAccessLog(Document):
	@staticmethod
	def clear_old_logs(days=90):
		"""Called daily by Log Settings (`default_log_clearing_doctypes` in the hooks)."""
		table = frappe.qb.DocType("Agent Access Log")
		frappe.db.delete(table, filters=(table.creation < (Now() - Interval(days=days))))
