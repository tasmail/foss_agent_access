"""A response as plain data, so that the OAuth logic can be tested without a web framework."""

import json
from dataclasses import dataclass, field
from urllib.parse import urlencode

NO_STORE = {"Cache-Control": "no-store", "Pragma": "no-cache"}


@dataclass
class Reply:
	status: int = 200
	body: str = ""
	headers: dict = field(default_factory=dict)
	content_type: str = "application/json"


def dumps(data):
	"""JSON as UTF-8 text. A lone surrogate (valid in JSON as `\\ud800`, not encodable) falls back to ASCII escapes."""
	text = json.dumps(data, separators=(",", ":"), ensure_ascii=False, default=str)
	try:
		text.encode("utf-8")
	except UnicodeEncodeError:
		return json.dumps(data, separators=(",", ":"), default=str)
	return text


def json_reply(data, status=200, no_store=False, headers=None):
	reply = Reply(status, dumps(data), dict(headers or {}))
	if no_store:
		reply.headers.update(NO_STORE)
	return reply


def forbidden(description=None):
	body = {"error": "access_denied"}
	if description:
		body["error_description"] = description
	return json_reply(body, 403, no_store=True)


def redirect(url, status=303):
	return Reply(status, "", {"Location": url, **NO_STORE})


def add_query(url, params):
	"""Append query parameters to a registered redirect URI (it has no fragment and may already have a query)."""
	return url + ("&" if "?" in url else "?") + urlencode(params)
