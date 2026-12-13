"""The routes the app exposes, read from the source (the wrappers need Frappe to import)."""

import ast
import importlib
import sys
import types
from pathlib import Path

import pytest

from foss_agent_access import oauth
from foss_agent_access.reply import Reply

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


def load_api(monkeypatch, authorization, csrf_token):
	"""`api.py` on a stand-in for the parts of Frappe and Werkzeug it uses; a response is just its status."""
	frappe = types.ModuleType("frappe")
	frappe.whitelist = lambda **kwargs: lambda function: function
	frappe.get_request_header = lambda name: authorization if name == "Authorization" else None
	frappe.session = types.SimpleNamespace(user="u@example.com", data={"csrf_token": csrf_token})
	frappe.request = types.SimpleNamespace(form=types.SimpleNamespace(to_dict=lambda flat: {}))
	limiter = types.ModuleType("frappe.rate_limiter")
	limiter.rate_limit = lambda **kwargs: lambda function: function
	wrappers = types.ModuleType("werkzeug.wrappers")
	wrappers.Response = lambda body, status, headers, content_type: status
	for name, module in (
		("frappe", frappe),
		("frappe.rate_limiter", limiter),
		("werkzeug", types.ModuleType("w")),
	):
		monkeypatch.setitem(sys.modules, name, module)
	monkeypatch.setitem(sys.modules, "werkzeug.wrappers", wrappers)
	for name in ("foss_agent_access.api", "foss_agent_access.store"):
		monkeypatch.delitem(sys.modules, name, raising=False)
	return importlib.import_module("foss_agent_access.api")


@pytest.mark.parametrize(("route", "logic"), [("consent", "decide"), ("disconnect", "disconnect")])
def test_the_consent_and_disconnect_posts_run_only_behind_the_guard(monkeypatch, route, logic):
	ran = []
	monkeypatch.setattr(oauth, logic, lambda *args: ran.append(args) or Reply(303))
	monkeypatch.setattr(oauth, "friendly_consent_reply", lambda reply, form: reply)
	for authorization, csrf_token, allowed in (
		("Bearer x", "t", False),
		(None, None, False),
		(None, "t", True),
	):
		ran.clear()
		status = getattr(load_api(monkeypatch, authorization, csrf_token), route)()
		assert (status, bool(ran)) == ((303, True) if allowed else (403, False))
	monkeypatch.delitem(sys.modules, "foss_agent_access.api", raising=False)
	monkeypatch.delitem(sys.modules, "foss_agent_access.store", raising=False)
