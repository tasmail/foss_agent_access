"""An in-memory stand-in for `foss_agent_access.store.FrappeStore`, so the logic runs without a bench."""

from foss_agent_access.config import Settings


class FakeStore:
	def __init__(self, enabled=True, public_address="https://erp.example.com"):
		self.settings = Settings(enabled, public_address)
		self.admin_clients = {}

	def get_settings(self):
		return self.settings

	def get_admin_client(self, client_id):
		return self.admin_clients.get(client_id)

	def admin_redirect_uris(self):
		return [uri for row in self.admin_clients.values() for uri in row["redirect_uris"]]

	def add_admin_client(self, client_id, name, redirect_uris, loopback=False, added_by="admin@example.com"):
		self.admin_clients[client_id] = {
			"name": name,
			"redirect_uris": list(redirect_uris),
			"loopback": loopback,
			"added_by": added_by,
		}
