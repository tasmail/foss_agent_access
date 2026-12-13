"""The thin Frappe-bound wrappers (`mcp.py`, `api.py`) called with a request built by hand: the address, the log writer."""

import json
import random

import frappe
import pytest
from werkzeug.test import EnvironBuilder
from werkzeug.wrappers import Request

from foss_agent_access import api, auth, config, mcp, tokens
from foss_agent_access.store import FrappeStore
from tests.integration.helpers import email, enable_module
from tests.integration.test_oauth import REDIRECT, RESOURCE, client  # noqa: F401 - a fixture shared with the OAuth tests


def set_request(method, path, *, data=None, query=None, ip="203.0.113.77", content_type=None):
	environ = EnvironBuilder(
		method=method, path=path, data=data, query_string=query, content_type=content_type
	).get_environ()
	frappe.local.request = Request(environ)
	frappe.local.request_ip = ip


def call_mcp(user, ip):
	enable_module()
	frappe.set_user(email(user))
	frappe.local.flags[auth.GRANT_FLAG] = {
		"user": email(user),
		"client_id": "aac_wiring",
		"name": "gwiring",
		"scope": "agent.read",
		"resource": RESOURCE,
	}
	frappe.local.flags[auth.TOKEN_FLAG] = "present"
	body = json.dumps(
		{
			"jsonrpc": "2.0",
			"id": 1,
			"method": "tools/call",
			"params": {"name": "list_documents", "arguments": {"doctype": "Faa Order", "fields": ["amount"]}},
		}
	)
	set_request("POST", config.MCP_PATH, data=body, ip=ip, content_type="application/json")
	return mcp.handle()


def test_the_endpoint_gives_the_log_the_address_the_user_and_the_tool():
	frappe.db.sql("delete from `tabAgent Access Log`")
	response = call_mcp("bob", "203.0.113.77")
	assert (
		response.status_code == 200
		and json.loads(response.get_data(as_text=True))["result"]["isError"] is False
	)
	frappe.set_user("Administrator")
	rows = frappe.get_all("Agent Access Log", fields=["user", "tool", "client_ip", "document_type", "result"])
	assert rows == [
		{
			"user": email("bob"),
			"tool": "list_documents",
			"client_ip": "203.0.113.77",
			"document_type": "Faa Order",
			"result": "ok",
		}
	]


def test_a_log_that_cannot_be_written_does_not_break_the_endpoint(monkeypatch):
	def broken(self, entry):
		raise RuntimeError("no log table")

	monkeypatch.setattr(FrappeStore, "add_log", broken)
	response = call_mcp("bob", "203.0.113.78")
	assert (
		response.status_code == 200
		and json.loads(response.get_data(as_text=True))["result"]["isError"] is False
	)


def test_the_endpoint_answers_401_to_a_session_that_is_not_the_tokens_user():
	enable_module()
	frappe.set_user(email("alice"))
	frappe.local.flags[auth.GRANT_FLAG] = {
		"user": email("bob"),
		"client_id": "x",
		"name": "g",
		"scope": "agent.read",
	}
	frappe.local.flags[auth.TOKEN_FLAG] = "present"
	set_request("POST", config.MCP_PATH, data="{}", content_type="application/json")
	assert mcp.handle().status_code == 401


def test_the_token_route_counts_requests_per_address(client):  # noqa: F811
	enable_module()
	frappe.set_user("Guest")
	ip = "203.0.113.90"
	form = {"grant_type": "authorization_code", "client_id": client, "code": "x", "redirect_uri": REDIRECT}
	statuses = []
	for _ in range(config.GUEST_PER_IP_PER_MINUTE + 1):
		set_request("POST", "/api/method/foss_agent_access.api.token", data=form, ip=ip)
		statuses.append(api.token().status_code)
	assert set(statuses[:-1]) == {400} and statuses[-1] == 429
	set_request("POST", "/api/method/foss_agent_access.api.token", data=form, ip="203.0.113.91")
	assert api.token().status_code == 400  # another address is not limited


def test_the_authorize_route_counts_valid_requests_per_address(client):  # noqa: F811
	enable_module()
	frappe.set_user("Guest")
	ip = "203.0.113.92"
	query = {
		"client_id": client,
		"redirect_uri": REDIRECT,
		"response_type": "code",
		"code_challenge": tokens.s256("v" * 50),
		"code_challenge_method": "S256",
		"resource": RESOURCE,
	}
	statuses = []
	for _ in range(config.GUEST_PER_IP_PER_MINUTE + 1):
		set_request("GET", "/api/method/foss_agent_access.api.authorize", query=query, ip=ip)
		statuses.append(api.authorize().status_code)
	assert set(statuses[:-1]) == {302} and statuses[-1] == 429


def test_the_revoke_route_counts_well_formed_tokens_per_address():
	enable_module()
	frappe.set_user("Guest")
	token = "faa_at_" + "0" * 32 + "." + "a" * 43
	statuses = []
	for _ in range(config.GUEST_PER_IP_PER_MINUTE + 1):
		set_request(
			"POST", "/api/method/foss_agent_access.api.revoke", data={"token": token}, ip="203.0.113.93"
		)
		statuses.append(api.revoke().status_code)
	assert set(statuses[:-1]) == {200} and statuses[-1] == 429


def test_registration_through_the_route_is_limited_per_address():
	enable_module()
	frappe.set_user("Guest")
	ip = f"198.51.100.{random.randint(1, 250)}"  # a fresh address: the limiter's counter outlives a rerun
	body = json.dumps({"client_name": "Faa Wiring", "redirect_uris": [REDIRECT]})
	for _ in range(config.REGISTER_PER_HOUR):
		set_request("POST", config.REGISTER_PATH, data=body, ip=ip, content_type="application/json")
		response = api.register()
		assert response.status_code == 201 and json.loads(response.get_data())["client_id"].startswith("aac_")
	set_request("POST", config.REGISTER_PATH, data=body, ip=ip, content_type="application/json")
	with pytest.raises(frappe.RateLimitExceededError):
		api.register()
