from frappe.model.document import Document

from foss_agent_access.store import FrappeStore


class AgentAccessClient(Document):
	def on_trash(self):
		FrappeStore().revoke_client(self.name)
