"""The two pages of a user: the consent page and "Connected assistants" (Frappe website pages in `www/`).

This module builds what the pages show and decides who may see it; the templates only print it, every value escaped.
Texts go through `translate`, which is Frappe's `_`; every string literal passed to it must be in `translations/uk.csv`
(a test checks that). A page shows nothing to anyone but the user the request or the grant belongs to.
"""

import time
from urllib.parse import urlsplit

from foss_agent_access import config
from foss_agent_access.clients import find_client
from foss_agent_access.oauth import MAX_REQUEST_ID

LOCAL_HOSTS = ("127.0.0.1", "::1", "localhost")


def scope_words(translate):
	return {
		"agent.read": translate("read the data you may see"),
		"agent.draft": translate("prepare drafts of documents (it never posts, cancels or deletes)"),
	}


def permission_lines(scope, words):
	"""The permissions of a grant in plain words. A draft permission includes reading, so both are shown."""
	scopes = set((scope or "").split(" "))
	if "agent.draft" in scopes:
		scopes.add("agent.read")
	return [words[name] for name in ("agent.read", "agent.draft") if name in scopes]


def client_origin(client, store, translate):
	"""Who vouches for the assistant: the app's own list or the administrator who added it, by name."""
	if client.pinned:
		return translate("known assistant")
	if client.added_by:
		return translate("added by {0}").format(store.full_name(client.added_by))
	return translate("added by an administrator")


def consent_data(request_id, user, store, translate):
	"""What the consent page shows for a pending request of this user, or an `error` text."""
	pending = (
		store.peek_pending(request_id)
		if isinstance(request_id, str) and 0 < len(request_id) <= MAX_REQUEST_ID
		else None
	)
	client = find_client(pending["client_id"], store) if pending and pending.get("user") == user else None
	if client is None:
		return {
			"error": translate("This request has expired or is not yours. Start again in your assistant.")
		}
	words = scope_words(translate)
	redirect = urlsplit(pending["redirect_uri"])
	return {
		"error": None,
		"title": translate("Connect an AI assistant"),
		"request_id": request_id,
		"action": config.CONSENT_PATH,
		"labels": {
			"assistant": translate("Assistant"),
			"user": translate("Signed in as"),
			"returns": translate("After you decide you return to"),
			"permissions": translate("It will be able to"),
		},
		"assistant": client.name,
		"origin": client_origin(client, store, translate),
		"user": user,
		"returns_to": redirect.netloc,
		"local_warning": (
			translate("This assistant returns to a program on your own computer.")
			if redirect.hostname in LOCAL_HOSTS
			else ""
		),
		"permissions": permission_lines(pending["scope"], words),
		"notice": translate(
			"It never has more rights than you. What the assistant reads is sent to the company that runs it."
		),
		"approve": translate("Approve"),
		"deny": translate("Deny"),
	}


def _when(epoch):
	return time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(epoch))


def alive(grant, now):
	"""A grant that can still be refreshed: not past its 30 days and not idle for 7 days (a dead one is not shown)."""
	return grant["refresh_expires"] > now and now - grant["last_used"] <= config.REFRESH_IDLE


def connections_data(user, store, translate, now=None, when=_when):
	"""What "Connected assistants" shows: the live grants of this user. `when` formats a time (epoch seconds)."""
	now = time.time() if now is None else now
	words = scope_words(translate)
	rows = []
	for grant in store.grants_of(user):
		if not alive(grant, now):
			continue
		client = find_client(grant["client_id"], store)
		rows.append(
			{
				"grant": grant["name"],
				"assistant": client.name
				if client
				else translate("An assistant that is no longer registered"),
				"permissions": permission_lines(grant["scope"], words),
				"connected": when(grant["refresh_expires"] - config.REFRESH_TTL),
				"refreshed": when(grant["last_used"]),
			}
		)
	return {
		"title": translate("Connected assistants"),
		"intro": translate("These assistants can act as you, with your rights, until you disconnect them."),
		"empty": translate("No assistant is connected."),
		"labels": {
			"connected": translate("Connected"),
			"refreshed": translate("Last renewed"),
			"permissions": translate("Permissions"),
		},
		"disconnect": translate("Disconnect"),
		"action": config.DISCONNECT_PATH,
		"rows": rows,
	}


# The headers of the two pages: never framed (a click on Approve must not be hijacked), never cached, no referrer (the
# consent address holds a request id).
PAGE_HEADERS = {
	"X-Frame-Options": "DENY",
	"Content-Security-Policy": "frame-ancestors 'none'",
	"Cache-Control": "no-store",
	"Pragma": "no-cache",
	"Referrer-Policy": "no-referrer",
}


def page_path(path):
	"""The path a website page is served for: Frappe also answers `/page/`, `/page.html` and the same with a query."""
	path = (path or "").rstrip("/")
	return path.removesuffix(".html")


def add_headers(response, request):
	"""`after_request` hook."""
	if response is not None and page_path(request.path) in (config.CONSENT_PAGE, config.CONNECTIONS_PAGE):
		for name, value in PAGE_HEADERS.items():
			response.headers[name] = value
