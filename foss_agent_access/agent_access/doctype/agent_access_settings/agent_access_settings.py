import frappe
from frappe.model.document import Document
from frappe.utils import get_url

from foss_agent_access.metadata import normalize_public_address
from foss_agent_access.store import FrappeStore


class AgentAccessSettings(Document):
	def validate(self):
		if not self.enabled:
			return
		if not self.public_address:
			self.public_address = get_url()
		try:
			self.public_address = normalize_public_address(self.public_address)
		except ValueError as error:
			frappe.throw(str(error))

	def on_update(self):
		if self.has_value_changed("enabled") and not self.enabled:
			FrappeStore().revoke_all()
