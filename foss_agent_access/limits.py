"""The limit on tool calls per user and assistant (plan D12): a counter in the cache, as Frappe's own rate limiter keys
only on the address or a form field. The guest routes use Frappe's rate limiter (`api.py`).

A counter is anything with `incr(key, amount, ttl) -> new value` (the store keeps them in the cache).
"""

import math

from foss_agent_access import config


class Limited(Exception):
	"""A limit was reached; `retry_after` is the seconds until it resets."""

	def __init__(self, retry_after):
		super().__init__("Too many requests")
		self.retry_after = max(1, math.ceil(retry_after))


def check_call(counter, grant, now):
	"""Count one tool call of this user through this assistant and refuse the one over the minute's limit."""
	minute, left = int(now // 60), 60 - now % 60
	if counter.incr(f"calls:{grant['user']}:{grant['client_id']}:{minute}", 1, 120) > config.CALLS_PER_MINUTE:
		raise Limited(left)
