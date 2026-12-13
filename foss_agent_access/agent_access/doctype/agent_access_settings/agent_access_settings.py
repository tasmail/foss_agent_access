from frappe.model.document import Document

from foss_agent_access.store import FrappeStore


class AgentAccessSettings(Document):
	def on_update(self):
		"""The emergency switch: saving it on ends every connection."""
		if self.disabled:
			FrappeStore().revoke_all()
