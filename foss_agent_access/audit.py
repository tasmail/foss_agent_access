"""The activity log: one row per tool call, without arguments or results (plan 6.4)."""

import time


def entry(grant, tool, summary, result, started, finished, ip):
	"""A row for `Agent Access Log`: who, which tool, which type and record, how many rows, filter field names, the
	outcome (`ok`, `error` or `limited`), the duration and the client address."""
	return {
		"user": grant["user"],
		"client_id": grant["client_id"],
		"tool": tool,
		"result": result,
		"duration_ms": max(0, int((finished - started) * 1000)),
		"client_ip": (ip or "")[:45],
		**summary,
	}


def safe_writer(write, counter, report, clock=time.time):
	"""A log writer that can never break a tool call: a failing write is swallowed, and reported once a minute at most
	(`report()` is the site's error log), so that a broken log table is noticed without a row of errors per call."""

	def log(row):
		try:
			write(row)
		except Exception:  # noqa: BLE001 - the log must never take the call down with it
			try:
				if counter.incr(f"logfail:{int(clock() // 60)}", 1, 120) == 1:
					report()
			except Exception:  # noqa: BLE001, S110 - not even the report may break the call
				pass

	return log
