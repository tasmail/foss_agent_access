import ast
import importlib
import re
from pathlib import Path

import pytest

from foss_agent_access import config

PACKAGE = Path(__file__).resolve().parent.parent / "foss_agent_access"
hooks = importlib.import_module("foss_agent_access.hooks")


def frappe_redirect(path):
	"""The matching `frappe.website.path_resolver.resolve_redirect` does for a hook rule (version-15)."""
	for rule in hooks.website_redirects:
		pattern = rule["source"].strip("/ ") + "$"
		if re.match(pattern, path.strip("/ ")):
			return re.sub(pattern, rule["target"], path.strip("/ ")), rule["redirect_http_status"]
	return None


@pytest.mark.parametrize(
	("path", "target"),
	[
		("/.well-known/oauth-protected-resource", "protected_resource_metadata"),
		("/.well-known/oauth-protected-resource" + config.MCP_PATH, "protected_resource_metadata"),
		("/.well-known/oauth-authorization-server", "authorization_server_metadata"),
	],
)
def test_the_well_known_paths_redirect_to_the_metadata_methods(path, target):
	location, status = frappe_redirect(path)
	assert location == f"/api/method/foss_agent_access.api.{target}"
	assert status == 307


@pytest.mark.parametrize(
	"path",
	[
		"/.well-known/oauth-authorization-server/extra",
		"/.well-known/oauth-protected-resource/anything",
		"/.well-known/oauth-protected-resource" + config.MCP_PATH + "/x",
		"/.well-known/oauth-protected-resource" + config.MCP_PATH + "x",
		"/.well-known/oauth-protected-resource/api/method/foss_agent_accessXmcp.handle",
		"/.well-known/oauth-protected-resourceX",
		"/xwell-known/oauth-protected-resource",
		"/.well-known/openid-configuration",
		"/.well-known/security.txt",
		"/.well-known/acme-challenge/token",
	],
)
def test_other_well_known_paths_are_not_touched(path):
	assert frappe_redirect(path) is None


def defined_functions(module_path):
	tree = ast.parse((PACKAGE / f"{module_path}.py").read_text())
	return {node.name for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}


def test_log_settings_clear_the_activity_log_after_90_days():
	assert hooks.default_log_clearing_doctypes == {"Agent Access Log": 90}
	assert "clear_old_logs" in defined_functions("agent_access/doctype/agent_access_log/agent_access_log")


def test_every_hook_target_exists():
	for name in ("after_request", "before_request", "auth_hooks", "before_uninstall"):
		for dotted in getattr(hooks, name, []):
			module, function = dotted.removeprefix("foss_agent_access.").rsplit(".", 1)
			assert function in defined_functions(module), dotted
	for rule in hooks.website_redirects:
		method = rule["target"].removeprefix("/api/method/foss_agent_access.")
		module, function = method.split(".")
		assert function in defined_functions(module)
