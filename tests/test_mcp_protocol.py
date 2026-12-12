import base64
import json

import pytest

from foss_agent_access import mcp_protocol as mcp
from foss_agent_access.policy import Policy
from tests.fakes import FakeBackend, FakeStore, doctype, field

BASE = "https://erp.example.com"


class Headers(dict):
	def get(self, name, default=None):
		for key, value in self.items():
			if key.lower() == name.lower():
				return value
		return default


ORDER = doctype(
	"Sales Order",
	[field("customer", "Link", options="Customer", in_list_view=1, writable=True)],
	is_submittable=True,
)
BACKEND = FakeBackend([ORDER], rows={"Sales Order": [{"name": "SO-1", "customer": "C"}]})


POLICY = Policy(frozenset({"Sales User"}), (("Sales User", "Sales Order", True, True),))


GRANT = {"name": "g1", "user": "a@example.com", "client_id": "aac_x"}
LOGS, COUNTER = [], FakeStore()


def context(scope="agent.read", origins=(), policy=POLICY, roles=("Sales User",), counter=None):
	return mcp.McpContext(
		BASE,
		{**GRANT, "scope": scope},
		BACKEND,
		lambda: set(origins),
		policy,
		frozenset(roles),
		counter or COUNTER,
		LOGS.append,
		"203.0.113.9",
		"Claude Code",
	)


def post(
	payload,
	headers=None,
	scope="agent.read",
	content_type="application/json",
	origins=(),
	body=None,
	method="POST",
):
	h = Headers({"Accept": "application/json, text/event-stream", **(headers or {})})
	data = body if body is not None else json.dumps(payload).encode()
	request = mcp.McpRequest(method, h, data, content_type)
	reply = mcp.serve(request, context(scope, origins))
	return reply, (json.loads(reply.body) if reply.body else None)


def rpc(method, params=None, id=1, **extra):
	message = {"jsonrpc": "2.0", "method": method, **extra}
	if id is not None:
		message["id"] = id
	if params is not None:
		message["params"] = params
	return message


INIT = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}}


def modern(method, params=None, **kw):
	"""A 2026-07-28 request with its metadata and headers."""
	meta = {mcp.META_VERSION: mcp.LATEST, mcp.META_CAPABILITIES: {}}
	params = {**(params or {}), "_meta": meta}
	headers = {"MCP-Protocol-Version": mcp.LATEST, "Mcp-Method": method, **kw.pop("headers", {})}
	return rpc(method, params, **kw), headers


def test_initialize_negotiates_the_legacy_version_and_offers_tools_only():
	reply, body = post(rpc("initialize", INIT))
	assert (
		reply.status == 200
		and reply.headers["Cache-Control"] == "no-store"
		and reply.content_type == "application/json"
	)
	result = body["result"]
	assert body["id"] == 1 and result["protocolVersion"] == "2025-11-25"
	assert result["capabilities"] == {"tools": {"listChanged": False}}
	assert result["serverInfo"]["name"] == "foss_agent_access" and "untrusted" in result["instructions"]
	assert "resultType" not in result
	assert (
		post(rpc("initialize", {**INIT, "protocolVersion": "1999-01-01"}))[1]["result"]["protocolVersion"]
		== "2025-11-25"
	)


@pytest.mark.parametrize(
	"params",
	[None, {}, {"protocolVersion": "x"}, {**INIT, "clientInfo": {"name": "c"}}, {**INIT, "capabilities": []}],
)
def test_initialize_needs_its_parameters(params):
	reply, body = post(rpc("initialize", params))
	assert reply.status == 400 and body["error"]["code"] == mcp.INVALID_PARAMS


def test_ping_notifications_and_unknown_methods():
	assert post(rpc("ping"))[1]["result"] == {}
	reply, body = post(rpc("notifications/initialized", id=None))
	assert reply.status == 202 and reply.body == "" and body is None
	reply, body = post(rpc("resources/list"))
	assert reply.status == 200 and body["error"]["code"] == mcp.METHOD_NOT_FOUND and body["id"] == 1
	assert post(rpc("tools/list", id="abc"))[1]["id"] == "abc"


def test_tools_list_and_call_run_the_tools_as_the_grants_user():
	body = post(rpc("tools/list"))[1]["result"]
	assert [t["name"] for t in body["tools"]][:2] == [
		"search_doctypes",
		"get_doctype_schema",
	] and "ttlMs" not in body
	reply, body = post(
		rpc(
			"tools/call",
			{"name": "list_documents", "arguments": {"doctype": "Sales Order", "fields": ["name"]}},
		)
	)
	result = body["result"]
	assert reply.status == 200 and result["isError"] is False
	assert json.loads(result["content"][0]["text"])["rows"] == [{"name": "SO-1"}]


def test_a_failed_tool_is_a_result_the_assistant_can_read_not_a_protocol_error():
	reply, body = post(rpc("tools/call", {"name": "list_documents", "arguments": {"doctype": "User"}}))
	assert (
		reply.status == 200
		and body["result"]["isError"] is True
		and "not available" in body["result"]["content"][0]["text"]
	)


@pytest.mark.parametrize(
	"params",
	[
		None,
		{},
		{"name": "delete_everything"},
		{"name": 5},
		{"name": "list_documents", "arguments": []},
		{"name": "list_documents", "arguments": "x"},
	],
)
def test_a_call_to_an_unknown_tool_or_with_bad_arguments_is_invalid_params(params):
	reply, body = post(rpc("tools/call", params))
	assert reply.status == 400 and body["error"]["code"] == mcp.INVALID_PARAMS


def test_an_unexpected_failure_in_a_tool_is_a_failed_result_and_elsewhere_an_internal_error(monkeypatch):
	def boom(*args):
		raise RuntimeError("secret detail")

	monkeypatch.setitem(mcp.tools.HANDLERS, "get_document", boom)
	reply, body = post(rpc("tools/call", {"name": "get_document", "arguments": {}}))
	assert reply.status == 200 and body["result"]["isError"] and "secret" not in reply.body
	monkeypatch.setattr(mcp, "_dispatch", boom)
	reply, body = post(rpc("ping"))
	assert reply.status == 500 and body["error"]["code"] == mcp.INTERNAL_ERROR and "secret" not in reply.body


def test_scopes_a_read_grant_reads_a_draft_grant_reads_too_and_a_grant_without_either_is_refused():
	assert mcp.scopes_of({"scope": "agent.read"}) == {"agent.read"}
	assert mcp.scopes_of({"scope": "agent.draft"}) == {"agent.draft", "agent.read"}
	assert post(rpc("tools/list"), scope="agent.draft")[0].status == 200
	for scope in ("", "other", None):
		reply, _ = post(rpc("tools/list"), scope=scope)
		assert reply.status == 403 and 'error="insufficient_scope"' in reply.headers["WWW-Authenticate"]
		assert (
			'scope="agent.read"' in reply.headers["WWW-Authenticate"]
			and "resource_metadata=" in reply.headers["WWW-Authenticate"]
		)
		assert post(rpc("tools/call", {"name": "search_doctypes"}), scope=scope)[0].status == 403
	assert post(rpc("ping"), scope="")[0].status == 200


def test_only_post_with_json_and_a_json_accept_is_served():
	reply, body = post(None, method="GET", body=b"")
	assert (
		reply.status == 405
		and reply.headers["Allow"] == "POST"
		and body["error"]["code"] == mcp.INVALID_REQUEST
	)
	for method in ("PUT", "DELETE", "OPTIONS"):
		assert post(rpc("ping"), method=method)[0].status == 405
	assert post(rpc("ping"), content_type="text/plain")[0].status == 415
	assert post(rpc("ping"), content_type="")[0].status == 415
	assert post(rpc("ping"), content_type="application/json; charset=utf-8")[0].status == 200
	assert post(rpc("ping"), headers={"Accept": "text/event-stream"})[0].status == 406
	assert post(rpc("ping"), headers={"Accept": "*/*"})[0].status == 200
	assert post(rpc("ping"), headers={"Accept": "application/*"})[0].status == 200


@pytest.mark.parametrize(
	"body",
	[
		b"",
		b"{",
		b"\xff\xfe",
		b"[]",
		b"[1,2]",
		b'"x"',
		b"5",
		b"null",
		b'{"jsonrpc":"1.0","method":"ping","id":1}',
		b'{"jsonrpc":"2.0","id":1}',
		b'{"jsonrpc":"2.0","method":5,"id":1}',
		b'{"jsonrpc":"2.0","method":"ping","id":1,"params":[]}',
		b'{"jsonrpc":"2.0","method":"ping","id":[1]}',
		b'{"jsonrpc":"2.0","method":"ping","id":1.5}',
		b'{"jsonrpc":"2.0","method":"ping","id":1,"result":{}}',
		b'{"jsonrpc":"2.0","method":"ping","id":1,"error":{}}',
	],
)
def test_a_malformed_body_is_a_json_rpc_error_never_a_crash(body):
	reply, parsed = post(None, body=body)
	assert reply.status == 400 and parsed["error"]["code"] in (mcp.PARSE_ERROR, mcp.INVALID_REQUEST)
	assert parsed["id"] is None  # the legacy envelope carries a null id


def test_a_large_body_is_refused():
	reply, _ = post(None, body=b" " * (mcp.MAX_BODY + 1))
	assert reply.status == 413
	assert post(None, body=json.dumps(rpc("ping")).encode() + b" " * 1000)[0].status == 200


def test_the_origin_must_be_the_site_or_a_registered_assistant_origin():
	assert post(rpc("ping"), headers={"Origin": BASE})[0].status == 200
	assert (
		post(
			rpc("ping"),
			headers={"Origin": "https://assistant.example"},
			origins=["https://assistant.example"],
		)[0].status
		== 200
	)
	for origin in (
		"https://evil.example",
		"null",
		"http://erp.example.com",
		BASE + ".evil.example",
		BASE + "/",
	):
		assert (
			post(rpc("ping"), headers={"Origin": origin}, origins=["https://assistant.example"])[0].status
			== 403
		), origin
	assert post(rpc("ping"))[0].status == 200  # no Origin header: not a browser


def test_a_protocol_version_header_is_validated():
	assert post(rpc("ping"), headers={"MCP-Protocol-Version": "2025-11-25"})[0].status == 200
	reply, body = post(rpc("ping"), headers={"MCP-Protocol-Version": "2024-11-05"})
	assert reply.status == 400 and body["error"]["code"] == mcp.UNSUPPORTED_VERSION
	assert body["error"]["data"]["supported"] == ["2026-07-28", "2025-11-25"]
	reply, body = post(rpc("ping", {"_meta": {mcp.META_VERSION: mcp.LATEST}}))
	assert reply.status == 400 and body["error"]["code"] == mcp.HEADER_MISMATCH


def test_the_2026_revision_discovers_instead_of_initialising_and_wraps_results():
	message, headers = modern("server/discover")
	reply, body = post(message, headers)
	result = body["result"]
	assert reply.status == 200 and result["supportedVersions"] == ["2026-07-28", "2025-11-25"]
	assert (
		result["resultType"] == "complete" and result["_meta"][mcp.META_SERVER]["name"] == "foss_agent_access"
	)
	assert result["ttlMs"] == 3_600_000 and result["cacheScope"] == "private"
	message, headers = modern("initialize", INIT)
	assert post(message, headers)[1]["error"]["code"] == mcp.METHOD_NOT_FOUND  # no handshake in this revision
	message, headers = modern("server/discover")
	assert (
		post(rpc("server/discover"))[1]["error"]["code"] == mcp.METHOD_NOT_FOUND
	)  # not for a legacy request


def test_the_2026_revision_checks_its_headers_and_metadata():
	message, headers = modern(
		"tools/call", {"name": "search_doctypes", "arguments": {}}, headers={"Mcp-Name": "search_doctypes"}
	)
	assert post(message, headers)[0].status == 200
	encoded = "=?base64?" + base64.b64encode(b"search_doctypes").decode() + "?="
	assert post(message, {**headers, "Mcp-Name": encoded})[0].status == 200
	for bad in (
		{"Mcp-Method": "tools/list"},
		{"Mcp-Name": "other"},
		{"Mcp-Name": "=?base64?!!!?="},
		{"Mcp-Name": "tool\nname"},
		{"Mcp-Name": "tö"},
	):
		reply, body = post(message, {**headers, **bad})
		assert reply.status == 400 and body["error"]["code"] == mcp.HEADER_MISMATCH, bad
	headers.pop("Mcp-Name")
	assert post(message, headers)[1]["error"]["code"] == mcp.HEADER_MISMATCH
	broken = json.loads(json.dumps(message))
	broken["params"]["_meta"][mcp.META_VERSION] = "2025-11-25"
	assert post(broken, {**headers, "Mcp-Name": "search_doctypes"})[1]["error"]["code"] == mcp.HEADER_MISMATCH
	del broken["params"]["_meta"]
	assert post(broken, {**headers, "Mcp-Name": "search_doctypes"})[1]["error"]["code"] == mcp.HEADER_MISMATCH
	nocaps = json.loads(json.dumps(message))
	nocaps["params"]["_meta"][mcp.META_CAPABILITIES] = []
	assert post(nocaps, {**headers, "Mcp-Name": "search_doctypes"})[1]["error"]["code"] == mcp.INVALID_PARAMS
	badid = json.loads(json.dumps(message))
	badid["params"]["_meta"][mcp.META_CLIENT] = {"name": "c"}
	assert post(badid, {**headers, "Mcp-Name": "search_doctypes"})[1]["error"]["code"] == mcp.INVALID_PARAMS


def test_the_2026_error_envelope_has_no_id_for_a_request_without_one():
	message, headers = modern("ping", id=None)
	headers["Mcp-Method"] = "other"
	reply, body = post(message, headers)
	assert reply.status == 400 and "id" not in body


def test_the_notification_of_the_2026_revision_is_accepted_after_its_header_checks():
	message, headers = modern("notifications/anything", id=None)
	assert post(message, headers)[0].status == 202


def call_draft(scope, policy=POLICY, roles=("Sales User",)):
	request = mcp.McpRequest(
		"POST",
		Headers({"Accept": "application/json"}),
		json.dumps(
			rpc(
				"tools/call",
				{
					"name": "create_draft",
					"arguments": {"doctype": "Sales Order", "values": {"customer": "C"}},
				},
			)
		).encode(),
		"application/json",
	)
	reply = mcp.serve(request, context(scope, policy=policy, roles=roles))
	return reply, json.loads(reply.body)


def test_the_draft_tool_needs_the_draft_scope_and_says_so_with_403():
	reply, body = call_draft("agent.read")
	assert reply.status == 403 and 'error="insufficient_scope"' in reply.headers["WWW-Authenticate"]
	assert 'scope="agent.draft"' in reply.headers["WWW-Authenticate"] and "result" not in body
	assert not [c for c in BACKEND.calls if c[0] == "create_draft"]


def test_a_draft_is_created_with_the_scope_and_a_rule():
	reply, body = call_draft("agent.read agent.draft")
	assert reply.status == 200 and body["result"]["isError"] is False
	assert json.loads(body["result"]["content"][0]["text"])["docstatus"] == 0
	assert BACKEND.calls[-1][0] == "create_draft"


def test_the_policy_decides_what_is_readable_and_without_one_nothing_is():
	tools_call = rpc(
		"tools/call", {"name": "list_documents", "arguments": {"doctype": "Sales Order", "fields": ["name"]}}
	)
	assert post(tools_call)[1]["result"]["isError"] is False
	other_role = mcp.McpContext(
		BASE, {"scope": "agent.read"}, BACKEND, lambda: set(), POLICY, frozenset({"Stock User"})
	)
	none = mcp.McpContext(BASE, {"scope": "agent.read"}, BACKEND, lambda: set())
	for ctx in (other_role, none):
		request = mcp.McpRequest(
			"POST", Headers({"Accept": "*/*"}), json.dumps(tools_call).encode(), "application/json"
		)
		assert json.loads(mcp.serve(request, ctx).body)["result"]["isError"] is True


def test_the_tool_list_follows_the_scope():
	read = [t["name"] for t in post(rpc("tools/list"))[1]["result"]["tools"]]
	both = [t["name"] for t in post(rpc("tools/list"), scope="agent.draft")[1]["result"]["tools"]]
	assert "create_draft" not in read and "create_draft" in both


def policy_none():
	return Policy()


def fresh():
	LOGS.clear()
	return FakeStore()


def call(counter, name="list_documents", arguments=None, scope="agent.read", **kw):
	arguments = (
		{"doctype": "Sales Order", "fields": ["name"], "filters": [["customer", "=", "SECRET-VALUE"]]}
		if arguments is None
		else arguments
	)
	message = json.dumps(rpc("tools/call", {"name": name, "arguments": arguments})).encode()
	request = mcp.McpRequest("POST", Headers({"Accept": "*/*"}), message, "application/json")
	reply = mcp.serve(request, context(scope, counter=counter, **kw))
	return reply, json.loads(reply.body)


def test_every_tool_call_writes_one_log_row_without_arguments_or_results():
	counter = fresh()
	call(counter)
	call(counter, arguments={"doctype": "User"})
	assert len(LOGS) == 2
	ok, failed = LOGS
	assert (ok["user"], ok["client_id"], ok["tool"], ok["result"], ok["document_type"]) == (
		"a@example.com",
		"aac_x",
		"list_documents",
		"ok",
		"Sales Order",
	)
	assert ok["row_count"] == 1 and ok["filter_fields"] == "customer" and ok["client_ip"] == "203.0.113.9"
	assert failed["result"] == "error" and failed["row_count"] == 0
	assert "SECRET-VALUE" not in json.dumps(LOGS) and "SO-1" not in json.dumps(LOGS)


def test_listing_and_pinging_are_not_calls():
	counter = fresh()
	post(rpc("tools/list"))
	post(rpc("ping"))
	assert LOGS == [] and counter.counters == {}


def test_the_61st_call_of_a_minute_is_429_with_retry_after_and_runs_nothing():
	counter = fresh()
	for _ in range(60):
		assert call(counter)[0].status == 200
	before = len(BACKEND.calls)
	reply, body = call(counter)
	assert (
		reply.status == 429
		and int(reply.headers["Retry-After"]) >= 1
		and body["error"]["code"] == mcp.INVALID_REQUEST
	)
	assert len(BACKEND.calls) == before
	assert LOGS[-1]["result"] == "limited" and LOGS[-1]["tool"] == "list_documents"


def test_the_daily_row_budget_ends_calls_that_return_rows_with_a_readable_result():
	counter = fresh()
	assert call(counter)[1]["result"]["isError"] is False
	day = int(__import__("time").time() // 86400)
	counter.counters[f"rows:g1:{day}"] = 5000
	reply, body = call(counter)
	assert (
		reply.status == 200
		and body["result"]["isError"] is True
		and "daily limit" in body["result"]["content"][0]["text"]
	)
	assert LOGS[-1]["result"] == "limited"
	counter.counters[f"rows:g1:{day}"] = 4999
	assert call(counter)[1]["result"]["isError"] is False  # the last row is still allowed
	assert counter.counters[f"rows:g1:{day}"] == 5000


def test_rows_are_counted_after_a_successful_call_only():
	counter = fresh()
	day = int(__import__("time").time() // 86400)
	call(counter)
	assert counter.counters[f"rows:g1:{day}"] == 1
	call(counter, arguments={"doctype": "User"})
	assert counter.counters[f"rows:g1:{day}"] == 1


def test_an_exhausted_row_budget_does_not_stop_a_draft_which_returns_no_rows():
	counter = fresh()
	day = int(__import__("time").time() // 86400)
	counter.counters[f"rows:g1:{day}"] = 5000
	values = {"doctype": "Sales Order", "values": {"customer": "C"}}
	reply, body = call(counter, "create_draft", values, scope="agent.read agent.draft")
	assert reply.status == 200 and body["result"]["isError"] is False and LOGS[-1]["result"] == "ok"


def test_the_draft_tool_is_listed_only_when_a_draft_rule_applies_to_the_users_roles():
	def names(**kw):
		request = mcp.McpRequest(
			"POST", Headers({"Accept": "*/*"}), json.dumps(rpc("tools/list")).encode(), "application/json"
		)
		reply = mcp.serve(request, context("agent.draft", **kw))
		return [t["name"] for t in json.loads(reply.body)["result"]["tools"]]

	assert "create_draft" in names()
	assert "create_draft" not in names(roles=("Stock User",))
	assert "create_draft" not in names(
		policy=Policy(frozenset({"Sales User"}), (("Sales User", "Sales Order", True, False),))
	)
	assert "create_draft" not in names(policy=Policy())


def test_the_assistants_name_reaches_the_draft_it_makes():
	BACKEND.labels.clear()
	reply, _ = call_draft("agent.read agent.draft")
	assert reply.status == 200 and BACKEND.labels == ["Claude Code"]


# --- A6 review: the log never breaks a call, the cheap limiter first, drafts capped, keys, nothing free-form in the log ---


def test_a_failing_log_write_never_breaks_a_call_and_is_reported_once_a_minute():
	from foss_agent_access import audit

	reports, writes = [], []

	def broken(row):
		writes.append(row)
		raise RuntimeError("the log table is gone")

	counter = FakeStore()
	safe = audit.safe_writer(broken, counter, lambda: reports.append(1), clock=lambda: 1_800_000_000.0)
	safe({"x": 1})
	safe({"x": 2})
	assert len(writes) == 2 and reports == [1]  # swallowed, reported once
	safe_report_fails = audit.safe_writer(broken, counter, lambda: 1 / 0, clock=lambda: 1_800_000_060.0)
	safe_report_fails({"x": 3})  # not even a failing report breaks the caller
	good = []
	audit.safe_writer(good.append, counter, lambda: None)({"y": 1})
	assert good == [{"y": 1}]


def test_a_tool_call_whose_log_write_fails_still_returns_its_result_and_a_draft_is_not_reported_as_failed():
	from foss_agent_access import audit

	counter = fresh()

	def broken(row):
		raise RuntimeError("no table")

	ctx = context(counter=counter)
	ctx.log = audit.safe_writer(broken, counter, lambda: None)
	message = json.dumps(
		rpc(
			"tools/call",
			{"name": "list_documents", "arguments": {"doctype": "Sales Order", "fields": ["name"]}},
		)
	).encode()
	reply = mcp.serve(mcp.McpRequest("POST", Headers({"Accept": "*/*"}), message, "application/json"), ctx)
	assert reply.status == 200 and json.loads(reply.body)["result"]["isError"] is False
	values = {"doctype": "Sales Order", "values": {"customer": "C"}}
	ctx = context("agent.read agent.draft", counter=counter)
	ctx.log = audit.safe_writer(broken, counter, lambda: None)
	message = json.dumps(rpc("tools/call", {"name": "create_draft", "arguments": values})).encode()
	reply = mcp.serve(mcp.McpRequest("POST", Headers({"Accept": "*/*"}), message, "application/json"), ctx)
	assert json.loads(reply.body)["result"]["isError"] is False


def test_a_limited_call_is_logged_once_per_minute_not_once_per_refused_call():
	counter = fresh()
	for _ in range(60):
		call(counter)
	LOGS.clear()
	for _ in range(5):
		assert call(counter)[0].status == 429
	assert [row["result"] for row in LOGS] == ["limited"]


def test_a_refused_call_does_not_look_up_the_policy_or_the_roles():
	counter = fresh()
	for _ in range(60):
		call(counter)
	looked = []
	ctx = context(counter=counter)
	ctx.policy = lambda: looked.append("policy") or POLICY
	ctx.roles = lambda: looked.append("roles") or frozenset({"Sales User"})
	message = json.dumps(
		rpc("tools/call", {"name": "list_documents", "arguments": {"doctype": "Sales Order"}})
	).encode()
	reply = mcp.serve(mcp.McpRequest("POST", Headers({"Accept": "*/*"}), message, "application/json"), ctx)
	assert reply.status == 429 and looked == []
	counter2 = fresh()
	ctx = context(counter=counter2)
	ctx.policy = lambda: looked.append("policy") or POLICY
	ctx.roles = lambda: looked.append("roles") or frozenset({"Sales User"})
	assert (
		mcp.serve(mcp.McpRequest("POST", Headers({"Accept": "*/*"}), message, "application/json"), ctx).status
		== 200
	)
	assert "policy" in looked and "roles" in looked


def test_a_tool_that_raises_unexpectedly_is_logged_as_an_error_with_no_free_text(monkeypatch):
	counter = fresh()

	def boom(*args):
		raise RuntimeError("secret detail")

	monkeypatch.setitem(mcp.tools.HANDLERS, "get_document", boom)
	reply, body = call(
		counter, "get_document", {"doctype": "Sales Order", "name": "<free text from the assistant>"}
	)
	assert reply.status == 200 and body["result"]["isError"] is True and "secret" not in reply.body
	assert len(LOGS) == 1 and LOGS[0]["result"] == "error" and LOGS[0]["document_type"] is None
	assert "free text" not in json.dumps(LOGS)


def test_the_log_keeps_no_text_of_a_failed_call():
	counter = fresh()
	call(
		counter,
		"list_documents",
		{"doctype": "Not A Real Type <script>", "filters": [["made up field", "=", 1]]},
	)
	assert (
		LOGS[0]["document_type"] is None and LOGS[0]["filter_fields"] == "" and LOGS[0]["result"] == "error"
	)


def draft_call(counter, **extra):
	values = {"doctype": "Sales Order", "values": {"customer": "C"}, **extra}
	return call(counter, "create_draft", values, scope="agent.read agent.draft")


def test_drafts_are_capped_per_grant_per_hour():
	counter = fresh()
	for _ in range(30):
		assert draft_call(counter)[0].status == 200
	reply, _ = draft_call(counter)
	assert reply.status == 429 and int(reply.headers["Retry-After"]) >= 1
	assert call(counter)[0].status == 200  # reads are not drafts


def test_the_same_request_key_makes_one_draft_and_a_failed_draft_gives_the_key_back():
	counter = fresh()
	before = len([c for c in BACKEND.calls if c[0] == "create_draft"])
	first = draft_call(counter, request_key="k1")[1]["result"]
	second = draft_call(counter, request_key="k1")[1]["result"]
	assert (
		first["isError"] is False
		and second["isError"] is True
		and "already made" in second["content"][0]["text"]
	)
	assert len([c for c in BACKEND.calls if c[0] == "create_draft"]) == before + 1
	other = draft_call(counter, request_key="k2")[1]["result"]
	assert other["isError"] is False
	bad = {"doctype": "Sales Order", "values": {"nope": 1}, "request_key": "k3"}
	assert call(counter, "create_draft", bad, scope="agent.read agent.draft")[1]["result"]["isError"] is True
	assert (
		draft_call(counter, request_key="k3")[1]["result"]["isError"] is False
	)  # the failed try released the key


SURROGATE = "\\ud800"  # valid in JSON, but not a character UTF-8 can encode


def raw_post(text):
	request = mcp.McpRequest("POST", Headers({"Accept": "*/*"}), text.encode(), "application/json")
	return mcp.serve(request, context())


@pytest.mark.parametrize(
	"text",
	[
		'{"jsonrpc":"2.0","id":"' + SURROGATE + '","method":"ping"}',
		'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_documents","arguments":{"doctype":"Sales Order","'
		+ SURROGATE
		+ '":1}}}',
		'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_documents","arguments":{"doctype":"Sales Order","filters":[["'
		+ SURROGATE
		+ '","=",1]]}}}',
		'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_documents","arguments":{"doctype":"Sales Order","filters":[["customer","'
		+ SURROGATE
		+ '",1]]}}}',
		'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"get_document","arguments":{"doctype":"Sales Order","name":"'
		+ SURROGATE
		+ '"}}}',
		'{"jsonrpc":"2.0","id":1,"method":"' + SURROGATE + '"}',
	],
)
def test_a_lone_surrogate_in_a_request_never_makes_an_unencodable_reply(text):
	reply = raw_post(text)
	reply.body.encode("utf-8")  # what the web layer does: it must not raise
	assert json.loads(reply.body)["jsonrpc"] == "2.0"
	assert reply.status in (200, 400)
