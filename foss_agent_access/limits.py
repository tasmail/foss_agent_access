"""Our own counters (plan D12): calls per user and assistant, rows per grant per day, requests per guest route.

A counter is anything with `incr(key, amount, ttl) -> new value` (the store keeps them in the cache, which Frappe's own
rate limiter cannot do per user). An amount of 0 reads a counter.
"""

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


def guest_limited(counter, route, now):
	"""Whether a guest route (authorize, token, revoke) has had too many requests this minute on this site."""
	minute, _ = _window(now, 60)
	return counter.incr(f"guest:{route}:{minute}", 1, 120) > config.GUEST_PER_MINUTE
