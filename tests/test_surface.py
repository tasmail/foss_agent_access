"""The routes the app exposes, read from the source (the wrappers need Frappe to import)."""

import ast
from pathlib import Path

from foss_agent_access import oauth

PACKAGE = Path(__file__).resolve().parent.parent / "foss_agent_access"


def whitelisted(module):
	"""`name -> keyword arguments` of every function decorated with `frappe.whitelist(...)`."""
	found = {}
	for node in ast.parse((PACKAGE / f"{module}.py").read_text()).body:
		if not isinstance(node, ast.FunctionDef):
			continue
		for decorator in node.decorator_list:
			call = decorator if isinstance(decorator, ast.Call) else None
			target = call.func if call else decorator
			if isinstance(target, ast.Attribute) and target.attr == "whitelist":
				found[node.name] = {k.arg: ast.literal_eval(k.value) for k in (call.keywords if call else [])}
	return found


def test_the_whitelisted_routes_are_exactly_these_with_these_methods_and_guest_rights():
	assert whitelisted("api") == {
		"protected_resource_metadata": {"allow_guest": True, "methods": ["GET"]},
		"authorization_server_metadata": {"allow_guest": True, "methods": ["GET"]},
		"authorize": {"allow_guest": True, "xss_safe": True, "methods": ["GET"]},
		"consent": {"methods": ["POST"]},
		"token": {"allow_guest": True, "xss_safe": True, "methods": ["POST"]},
		"revoke": {"allow_guest": True, "xss_safe": True, "methods": ["POST"]},
		"register": {"allow_guest": True, "xss_safe": True, "methods": ["POST"]},
		"disconnect": {"methods": ["POST"]},
	}
	assert whitelisted("mcp") == {
		"handle": {"allow_guest": True, "xss_safe": True, "methods": ["GET", "POST"]}
	}
	for other in PACKAGE.glob("*.py"):
		if other.stem not in ("api", "mcp"):
			assert not whitelisted(other.stem), other


def test_the_consent_post_needs_a_session_csrf_token_and_no_authorization_header():
	assert oauth.consent_allowed(None, "token") and oauth.consent_allowed("", "token")
	assert not oauth.consent_allowed("Bearer x", "token") and not oauth.consent_allowed("Bearer x", None)
	assert not oauth.consent_allowed(None, None) and not oauth.consent_allowed(None, "")
