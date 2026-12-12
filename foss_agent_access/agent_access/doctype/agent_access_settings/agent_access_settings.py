import frappe
from frappe.model.document import Document
from frappe.utils import get_url

from foss_agent_access import metadata, policy, retention
from foss_agent_access.frappe_backend import FrappeBackend
from foss_agent_access.store import FrappeStore


class AgentAccessSettings(Document):
	def validate(self):
		problem = retention.setting_problem(self.log_retention_days)
		if problem:
			frappe.throw(problem)
		self.check_rules()
		if not self.enabled:
			return
		if not self.public_address:
			self.public_address = get_url()
		try:
			self.public_address = metadata.normalize_public_address(self.public_address)
		except ValueError as error:
			frappe.throw(str(error))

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
		before = self.get_doc_before_save()
		if metadata.switched_off(before.enabled if before else 0, self.enabled):
			FrappeStore().revoke_all()
