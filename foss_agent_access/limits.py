"""Our own counters (plan D12): calls per user and assistant, rows per grant per day, requests per guest route.

A counter is anything with `incr(key, amount, ttl) -> new value` (the store keeps them in the cache, which Frappe's own
rate limiter cannot do per user). An amount of 0 reads a counter.
"""

import hashlib

from foss_agent_access import config


class Limited(Exception):
	"""A limit was reached; `retry_after` is the seconds until it resets."""

	def __init__(self, retry_after):
		super().__init__("Too many requests")
		self.retry_after = max(1, int(retry_after))


def _window(now, seconds):
	return int(now // seconds), seconds - now % seconds


def check_call(counter, grant, now):
	"""Count one tool call of this user through this assistant and refuse the one over the minute's limit."""
	minute, left = _window(now, 60)
	key = f"calls:{grant['user']}:{grant['client_id']}:{minute}"
	if counter.incr(key, 1, 120) > config.CALLS_PER_MINUTE:
		raise Limited(left)


def rows_left(counter, grant, now):
	day, _ = _window(now, 86400)
	return config.ROWS_PER_DAY - counter.incr(f"rows:{grant['name']}:{day}", 0, 2 * 86400)


def add_rows(counter, grant, rows, now):
	if rows:
		day, _ = _window(now, 86400)
		counter.incr(f"rows:{grant['name']}:{day}", rows, 2 * 86400)


def guest_wait(counter, route, now, ip=""):
	"""Seconds until a request of this guest route is accepted again, 0 when it is accepted now.

	Counted per address and for the whole site, and only for requests that already passed the cheap validation, so that
	junk cannot use up the allowance of real ones."""
	minute, left = _window(now, 60)
	site = counter.incr(f"guest:{route}:{minute}", 1, 120)
	mine = counter.incr(f"guest:{route}:{ip}:{minute}", 1, 120) if ip else 0
	if site > config.GUEST_PER_MINUTE or mine > config.GUEST_PER_IP_PER_MINUTE:
		return max(1, int(left))
	return 0


def check_draft(counter, grant, now):
	"""At most `DRAFTS_PER_HOUR` drafts an hour per grant."""
	hour, left = _window(now, 3600)
	if counter.incr(f"drafts:{grant['name']}:{hour}", 1, 7200) > config.DRAFTS_PER_HOUR:
		raise Limited(left)


def _key_name(grant, key):
	return "draftkey:" + hashlib.sha256(f"{grant['name']}:{key}".encode()).hexdigest()


def seen_key(counter, grant, key, now):
	"""Reserve this `request_key` of the grant for 10 minutes; True when it was already reserved (a retry of a draft)."""
	return counter.incr(_key_name(grant, key), 1, config.DRAFT_KEY_TTL) > 1


def release_key(counter, grant, key):
	"""Give the key back when the draft was not made, so that a corrected retry is not taken for a duplicate."""
	counter.incr(_key_name(grant, key), -1, config.DRAFT_KEY_TTL)


def once_per_window(counter, name, grant, now):
	"""True the first time in each minute: used to log a limited call once, not once per refused call."""
	minute, _ = _window(now, 60)
	return counter.incr(f"{name}:{grant['user']}:{grant['client_id']}:{minute}", 1, 120) == 1
