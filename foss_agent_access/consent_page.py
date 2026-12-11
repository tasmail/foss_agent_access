"""A minimal consent page: the facts the user decides on and two buttons. The designed page in the site shell comes later.

Every value that came from outside is escaped. The page is never cached and cannot be framed.
"""

from html import escape
from urllib.parse import urlsplit

from foss_agent_access import config
from foss_agent_access.reply import NO_STORE, Reply

SCOPE_WORDS = {
	"agent.read": "read the data you may see",
	"agent.draft": "prepare drafts of documents (it never posts, cancels or deletes)",
}


def render(consent, csrf_token):
	client = consent.client
	origin = (
		"added by an administrator" + (f" ({client.added_by})" if client.added_by else "")
		if not client.pinned
		else "known assistant"
	)
	host = urlsplit(consent.redirect_uri).netloc
	warning = (
		"<p><strong>This assistant returns to a program on your own computer.</strong></p>"
		if urlsplit(consent.redirect_uri).hostname in ("127.0.0.1", "::1", "localhost")
		else ""
	)
	scopes = "".join(f"<li>{escape(SCOPE_WORDS[scope])}</li>" for scope in consent.scopes)
	body = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connect an AI assistant</title></head>
<body style="font-family: sans-serif; max-width: 32rem; margin: 2rem auto; padding: 0 1rem">
<h1>Connect an AI assistant</h1>
<p><strong>{escape(client.name)}</strong> ({escape(origin)}) asks to act as <strong>{escape(consent.user)}</strong>.</p>
<p>After you approve, you return to <strong>{escape(host)}</strong>.</p>
{warning}
<p>It will be able to:</p><ul>{scopes}</ul>
<p>It never has more rights than you. What the assistant reads is sent to the company that runs it.</p>
<form method="post" action="{escape(config.CONSENT_PATH)}">
<input type="hidden" name="csrf_token" value="{escape(csrf_token)}">
<input type="hidden" name="request_id" value="{escape(consent.request_id)}">
<button type="submit" name="decision" value="approve">Approve</button>
<button type="submit" name="decision" value="deny">Deny</button>
</form></body></html>"""
	headers = {
		**NO_STORE,
		"X-Frame-Options": "DENY",
		"Content-Security-Policy": "frame-ancestors 'none'; default-src 'none'; style-src 'unsafe-inline'",
		"Referrer-Policy": "no-referrer",
	}
	return Reply(200, body, headers, "text/html")
