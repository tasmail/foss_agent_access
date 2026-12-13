import frappe
from frappe.model.document import Document

from foss_agent_access import policy
from foss_agent_access.frappe_backend import FrappeBackend
from foss_agent_access.store import FrappeStore


class AgentAccessSettings(Document):
	def validate(self):
		self.check_rules()

	def check_rules(self):
		def info_of(doctype):
			if not frappe.db.exists("DocType", doctype):
				return None
			meta = frappe.get_meta(doctype)
			return {
				"name": meta.name,
				"module": meta.module,
				"issingle": bool(meta.issingle),
				"istable": bool(meta.istable),
				"is_submittable": bool(meta.is_submittable),
			}

		rules = [(row.role, row.document_type, bool(row.read), bool(row.draft)) for row in self.rules]
		problems = policy.connect_role_problems([row.role for row in self.connect_roles])
		problems += policy.rule_problems(rules, info_of, FrappeBackend().draft_blockers)
		if problems:
			frappe.throw("<br>".join(problems))

	def on_update(self):
		"""The emergency switch: saving it on ends every connection."""
		if self.disabled:
			FrappeStore().revoke_all()
