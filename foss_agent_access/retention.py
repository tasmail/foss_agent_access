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


def clean():
	"""Scheduler job: delete the log rows older than the retention."""
	from foss_agent_access.store import FrappeStore

	store = FrappeStore()
	store.delete_logs_older_than(retention_days(store.get_retention_days()))
