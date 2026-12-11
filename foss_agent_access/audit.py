"""The activity log: one row per tool call, without arguments or results (plan 6.4)."""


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
