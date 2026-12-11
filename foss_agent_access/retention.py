"""The daily clean-up of the activity log (plan D7: 90 days, configurable)."""

from foss_agent_access import config

MAX_DAYS = 3650


def retention_days(value):
	"""The setting as a number of days; an empty, zero, negative or silly value falls back to the default."""
	try:
		days = int(value)
	except (TypeError, ValueError):
		return config.LOG_RETENTION_DAYS
	return days if 1 <= days <= MAX_DAYS else config.LOG_RETENTION_DAYS


def setting_problem(value):
	"""Why the retention setting cannot be saved, or None (an empty value means the default)."""
	if value in (None, ""):
		return None
	try:
		days = int(value)
	except (TypeError, ValueError):
		return "The retention must be a whole number of days"
	if not 1 <= days <= MAX_DAYS:
		return f"The retention must be between 1 and {MAX_DAYS} days"
	return None


def clean():
	"""Scheduler job: delete the log rows older than the retention."""
	from foss_agent_access.store import FrappeStore

	store = FrappeStore()
	store.delete_logs_older_than(retention_days(store.get_retention_days()))
