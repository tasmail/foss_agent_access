import frappe
from frappe.model.document import Document

from foss_agent_access import clients
from foss_agent_access.store import FrappeStore


class AgentAccessClient(Document):
	def autoname(self):
		self.name = clients.new_client_id()

	def validate(self):
		self.display_name = clients.clean_name(self.display_name)
		try:
			clients.validate_registration(
				self.display_name, [row.uri for row in self.redirect_uris], self.loopback
			)
		except ValueError as error:
			frappe.throw(str(error))

	def on_update(self):
		"""New redirect addresses or a changed loopback rule end the grants made under the old ones."""
		before = self.get_doc_before_save()
		if before and clients.grants_must_end(
			[row.uri for row in before.redirect_uris],
			before.loopback,
			[row.uri for row in self.redirect_uris],
			self.loopback,
		):
			FrappeStore().revoke_client(self.name)

	def on_trash(self):
		FrappeStore().revoke_client(self.name)
