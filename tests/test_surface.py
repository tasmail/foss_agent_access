"""The routes the app exposes, read from the source (the wrappers need Frappe to import)."""

import ast
import re
from pathlib import Path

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


def test_there_is_no_introspection_or_userinfo_route_and_registration_is_rate_limited():
	names = {name for module in ("api", "mcp") for name in whitelisted(module)}
	assert not any(re.search(r"introspect|userinfo|openid|profile", name) for name in names)
	source = (PACKAGE / "api.py").read_text()
	assert (
		"@rate_limit(limit=config.REGISTER_PER_HOUR"
		in source[source.index("def revoke") : source.index("def register")]
	)


def test_the_consent_post_never_runs_for_a_bearer_request_and_needs_a_csrf_token():
	source = (PACKAGE / "api.py").read_text()
	body = source[source.index("def consent") : source.index("def token")]
	assert "oauth.consent_allowed(" in body
	assert (
		'frappe.get_request_header("Authorization")' in body
		and 'frappe.session.data.get("csrf_token")' in body
	)
	assert (
		"allow_guest" not in source[source.index("@frappe.whitelist(methods=") : source.index("def consent")]
	)


def test_the_disconnect_post_has_the_same_guard_as_the_consent_post():
	source = (PACKAGE / "api.py").read_text()
	body = source[source.index("def disconnect") :]
	assert "oauth.consent_allowed(" in body and 'frappe.get_request_header("Authorization")' in body
	assert 'frappe.session.data.get("csrf_token")' in body and "frappe.session.user" in body


def test_the_token_and_revoke_routes_read_the_body_not_the_query():
	source = (PACKAGE / "api.py").read_text()
	for name in ("token", "revoke"):
		body = source[source.index(f"def {name}") :].split("\n\n\n")[0]
		assert "request.form" in body and "request.args" not in body and "form_dict" not in body


def test_nothing_prints_or_logs_and_only_the_tool_backend_writes_an_error_log():
	for path in PACKAGE.rglob("*.py"):
		source = path.read_text()
		assert "print(" not in source and "logger" not in source, path
		if path.name not in ("frappe_backend.py", "mcp.py"):
			assert "log_error" not in source, path


def test_authorize_hands_a_valid_request_to_the_consent_page_and_never_renders_it_itself():
	source = (PACKAGE / "api.py").read_text()
	body = source[source.index("def authorize") : source.index("def consent")]
	assert "config.CONSENT_PAGE" in body and "request_id=" in body and "text/html" not in source


def test_the_consent_post_answers_a_browser_with_a_page_not_with_json():
	source = (PACKAGE / "api.py").read_text()
	body = source[source.index("def consent") : source.index("def token")]
	assert "oauth.friendly_consent_reply(" in body and "oauth.decide(" in body
