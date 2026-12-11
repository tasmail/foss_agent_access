import frappe
from frappe.model.document import Document
from frappe.utils import get_url

from foss_agent_access import metadata
from foss_agent_access.store import FrappeStore


class AgentAccessSettings(Document):
	def validate(self):
		if not self.enabled:
			return
		if not self.public_address:
			self.public_address = get_url()
		try:
			self.public_address = metadata.normalize_public_address(self.public_address)
		except ValueError as error:
			frappe.throw(str(error))

	def on_update(self):
		before = self.get_doc_before_save()
		if metadata.switched_off(before.enabled if before else 0, self.enabled):
			FrappeStore().revoke_all()
