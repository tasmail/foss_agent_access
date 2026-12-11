"""Shared pytest setup: the integration tests need a Frappe bench and are skipped (not collected) without one."""

try:
	import frappe  # noqa: F401
except ImportError:
	collect_ignore = ["integration"]
