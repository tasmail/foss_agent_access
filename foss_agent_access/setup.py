"""Install and uninstall hooks."""

from foss_agent_access.store import FrappeStore


def before_uninstall():
	"""Revoke every grant and drop the pending codes before the app's tables go."""
	FrappeStore().revoke_all()
