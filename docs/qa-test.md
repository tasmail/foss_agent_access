# Testing the app on a QA site

For a person with administrator access to a **test site** (never a production site) with the app installed. Use synthetic
data and throwaway users only. Nothing here may print or store a token in a log, a chat or a ticket: the script below keeps
tokens in a file readable only by its owner and prints names, status codes and lengths.

Replace `https://erp.example.com` by the site's public address.

## 1. Switch it on

1. Open `Agent Access Settings`. Tick **Enabled**, enter the **Public address** (`https://erp.example.com`, an https origin
   without a path), save. While the module is off, every route below answers 403.
2. **Roles that may connect an assistant**: add one throwaway role, for example `Assistant Tester`. The user Administrator and
   (unless listed) System Manager cannot connect.
3. **What assistants may open**: add rules for that role: `Item` read; `Material Request` read and drafts (a submittable
   type). Closed types (User, Role, File, ...) are refused when saving.
4. Create a throwaway user with the role `Assistant Tester` plus the ordinary roles needed to read items and to create material
   requests, and a second user without that role. Optionally add a user permission on a company, an `if_owner` rule, or a
   field of a higher permission level to see that reads follow them.
5. Create an **Agent Access Client** (list in the desk): name `QA client`, the redirect address `http://127.0.0.1/cb`, tick
   **Loopback** (any port then works for that address). Copy its generated client id (it starts with `aac_`).

## 2. Look at the metadata (checks 1, 2)

```
curl -si https://erp.example.com/.well-known/oauth-authorization-server
curl -si https://erp.example.com/.well-known/oauth-protected-resource
curl -si https://erp.example.com/api/method/foss_agent_access.mcp.handle      # 401 with WWW-Authenticate
```

Expect a 307 to the metadata method, then a document that lists only `S256`, only `code`, the two grant types, `none`, no
`registration_endpoint`, and `resource` equal to the MCP address. The last call must answer 401 with a `WWW-Authenticate`
header holding `resource_metadata`. Switch the module off and on again: 403 while off.

## 3. Connect with a plain HTTP client (checks 5, 5a, 6, 7, 8, 9)

Save this as `connect.py` outside the repository. It prints no token. Run `python3 connect.py start`, open the printed address
in a browser where the throwaway user is logged in, approve, copy the address the browser tries to open (it will not load,
the port is not listening), then run `python3 connect.py finish '<that address>'`.

```python
import base64, hashlib, json, os, secrets, sys, urllib.parse, urllib.request

BASE, CLIENT = "https://erp.example.com", "aac_PASTE_THE_CLIENT_ID"
REDIRECT, STATE_FILE = "http://127.0.0.1:53124/cb", os.path.expanduser("~/.qa-assistant.json")
RESOURCE = BASE + "/api/method/foss_agent_access.mcp.handle"
TOKEN = BASE + "/api/method/foss_agent_access.api.token"


def save(data):
	with open(os.open(STATE_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
		json.dump(data, handle)


def post(url, fields):
	request = urllib.request.Request(url, urllib.parse.urlencode(fields).encode())
	try:
		with urllib.request.urlopen(request) as response:
			return response.status, json.load(response)
	except urllib.error.HTTPError as error:
		return error.code, json.load(error)


if sys.argv[1] == "start":
	verifier = secrets.token_urlsafe(48)
	challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
	save({"verifier": verifier})
	query = urllib.parse.urlencode(
		{
			"client_id": CLIENT,
			"redirect_uri": REDIRECT,
			"response_type": "code",
			"code_challenge": challenge,
			"code_challenge_method": "S256",
			"resource": RESOURCE,
			"scope": "agent.read agent.draft",
			"state": "qa",
		}
	)
	print(BASE + "/api/method/foss_agent_access.api.authorize?" + query)
elif sys.argv[1] == "finish":
	returned = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(sys.argv[2]).query))
	assert returned.get("state") == "qa" and returned.get("iss") == BASE, "state or iss missing"
	state = json.load(open(STATE_FILE))
	status, body = post(
		TOKEN,
		{
			"grant_type": "authorization_code",
			"code": returned["code"],
			"code_verifier": state["verifier"],
			"client_id": CLIENT,
			"redirect_uri": REDIRECT,
		},
	)
	print("token endpoint:", status, sorted(body))
	if status == 200:
		save({**state, "access": body["access_token"], "refresh": body["refresh_token"]})
elif sys.argv[1] == "refresh":
	state = json.load(open(STATE_FILE))
	status, body = post(
		TOKEN, {"grant_type": "refresh_token", "refresh_token": state["refresh"], "client_id": CLIENT}
	)
	print("refresh:", status, sorted(body))
	if status == 200:
		save({**state, "access": body["access_token"], "refresh": body["refresh_token"]})
elif sys.argv[1] == "call":  # python3 connect.py call tools/list '{}'
	state = json.load(open(STATE_FILE))
	message = {"jsonrpc": "2.0", "id": 1, "method": sys.argv[2], "params": json.loads(sys.argv[3])}
	request = urllib.request.Request(
		RESOURCE,
		json.dumps(message).encode(),
		{
			"Authorization": "Bearer " + state["access"],
			"Content-Type": "application/json",
			"Accept": "application/json, text/event-stream",
		},
	)
	try:
		with urllib.request.urlopen(request) as response:
			print(response.status, response.read().decode()[:2000])
	except urllib.error.HTTPError as error:
		print(error.code, error.headers.get("WWW-Authenticate"), error.read().decode()[:500])
```

Then run `python3 connect.py call initialize '{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"qa","version":"1"}}'`,
`call tools/list '{}'` and the calls of section 6. To use the 2026-07-28 revision send the headers described in the protocol
page of the specification.

## 4. Connect with MCP Inspector (check 16)

Run `npx @modelcontextprotocol/inspector`, choose transport **Streamable HTTP**, enter the MCP address, open the OAuth
settings and enter the client id of the `QA client`. If Inspector's callback address differs from the registered one, add its
exact path to the client (the port may differ because **Loopback** is ticked). Sign in as the throwaway user and approve on the
consent page. Then list the tools and call each one. Record the client name and version and how it registered.

## 5. The two pages in a browser (check 17)

Do these in a private window with the throwaway user, once in Ukrainian and once in English (the user's language setting), at
1280 and at 375 pixels width. Take a screenshot of each step.

1. **Guest, authorize, login, consent.** Not signed in, open the address that `connect.py start` prints. Expect the login page,
   and after signing in the consent page at `/assistant-consent?request_id=...` (not an error page). It shows the assistant
   name, "known assistant" or "added by" with the administrator's full name, the signed-in user, the host the user returns
   to (and a warning for a local address), the permissions in words (an `agent.draft` grant shows reading and drafts), and
   two buttons at least 44 pixels high, stacked at 375 pixels, with a visible focus ring when reached with Tab.
2. **Approve and Deny.** Approve: the browser goes to the registered redirect address with `code`, `state` and `iss`. Start
   again and press Deny: `error=access_denied`, `state` and `iss`.
3. **Repeated or stale.** After an Approve, press the browser's Back button and Approve again: the consent page answers in words
   that the request expired or is not yours (never raw JSON). The same after switching the module off between opening the
   page and pressing a button. A request opened by another user shows the same text. (A stale CSRF token, for example after
   logging out in another tab, is refused by Frappe with its own page; that is known.)
4. **Connected assistants.** Open the page from the portal menu and from the button on `Agent Access Settings`. It lists
   only your live connections, with the assistant name, permissions in words, the connection and last renewal times in your
   date format; a connection past 30 days or idle for 7 days is not listed. Press Disconnect: back on the page, the row is
   gone and the token answers 401. A second user does not see the first user's connection and cannot disconnect it by posting its
   name.
5. **Headers.** With the session cookie, `curl -I` each of `/assistant-consent`, `/assistant-consent/`,
   `/assistant-consent.html`, `/assistant-connections`, `/assistant-connections/`, `/assistant-connections.html`: every one
   carries `X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`, `Cache-Control: no-store`, `Pragma:
   no-cache` and `Referrer-Policy: no-referrer`. A page that cannot be put in a frame must still be reachable by the
   redirect after Approve (the policy has no `form-action`).
6. **Guest on a page.** Signed out, open `/assistant-connections`: the login page, and after login the same page.

## 6. The checks of the plan (section 9)

Note on check 15: the cap of 120 requests a minute on each guest route (authorize, token, revoke) is counted for the whole site, not per address (accepted for the first version): a flood from one address can lock everyone out of that route for a minute. Run the burst test last, and wait a minute afterwards before other checks.

| Check | What to do | Expect |
| --- | --- | --- |
| 1 | Module off, then the metadata and MCP routes | 403 |
| 3 | With a valid token (header only) request `/api/resource/Item`, `/api/method/frappe.client.get_list`, `frappe.client.delete`, `/api/v2/document/Item`, the MCP address with `?cmd=frappe.client.delete`, a body with a `cmd` key, `/backups/x`, `/private/files/x`, `frappe.integrations.oauth2.introspect_token`, `openid_profile`; also with a cookie of another user; the scheme written `Bearer`, `bearer`, `BEARER` | every one 401 or 403, no user identity in any answer; the cookie session alone on the MCP address 401; an invalid or expired token on the MCP address 401 with `WWW-Authenticate` |
| 4 | The `QA client` connects; an unknown `client_id` on the authorize address; save a client with an `http://` redirect that is not loopback; delete the client | the client works; the unknown id shows an error page and never redirects; saving the bad client is refused; deleting the client ends its grants |
| 5 | Authorize without `code_challenge`, with `plain`, with `response_type=token`; approve with S256 | refused with an error redirect (or an error page when the redirect address is not registered); the approved flow ends with `code`, `state`, `iss` |
| 5a | A wrong or missing verifier, a wrong `redirect_uri`, an expired code, a second use of a code; a challenge of 42 or 129 characters; an omitted or `[::1]` `redirect_uri`; an unknown `client_id`; a Deny; the consent POST with only a bearer token; the CORS headers from a registered origin | each failed redemption burns the code; a second use revokes the grant minted from it; OAuth errors, never a 500; Deny carries `state` and `iss`; the consent POST with a bearer token is 403; `Cache-Control: no-store` on token answers |
| 6 | Connect twice with the same user; set `skip_authorization` in Frappe's OAuth settings; send `prompt=consent` | the consent page is shown every time; `prompt=none` returns `consent_required` |
| 7 | Wait over 60 seconds before redeeming a code | `invalid_grant` |
| 8 | `connect.py refresh` twice with the same old refresh token (save a copy first); wait over 7 days idle, or over 30 days | a new pair each time; reuse of the old token is `invalid_grant` and the grant is revoked; the old limits refuse |
| 9 | Use the token against another site | 401 |
| 10 | As the throwaway user: list and read allowed types; ask for a user permission company, an `if_owner` document and a higher-level field; ask for a type with no rule, `User`, `File`; `create_draft` with a read-only grant | only what the user may see; a closed or unruled type answers "does not exist or is not available"; `create_draft` is not listed for a read-only grant and a call answers 403 `insufficient_scope` |
| 11 | With `agent.draft`: create a Material Request draft with `docstatus: 1` in the values; try a non-submittable type and a type with an enabled notification | `docstatus` 0 and the owner is the user; the other two are refused; no tool can post, cancel or delete |
| 12 | The user without the role tries to connect; remove the role of a connected user; list System Manager among the roles and try as System Manager | no consent for the user without the role; the connection stops working; System Manager only when listed |
| 13 | Revoke on the "Connected assistants" page (`/assistant-connections`); disable the user; switch the module off; uninstall on a throwaway site | 401 at once; refresh also refused for a disabled user; off and uninstall revoke everything |
| 14 | Open `Agent Access Log` | one row per tool call, with the type, record, row count and filter field names, and no arguments or results; rows older than the retention are removed by the daily job |
| 15 | Send more than 60 calls in a minute; read more than 5,000 rows in a day; many authorize or token requests in a minute | 429 with `Retry-After`; the daily limit message; 429 on the guest routes |
| 17 | The browser steps of section 5 | as described there |

## 7. The concurrency and wiring checks the unit tests cannot do

Two redemptions of the same code at the same time: one succeeds, the other is `invalid_grant` and the grant is revoked. Two
refreshes with the same token at the same time: the same. The consent POST with a cookie session and no CSRF token, and with an
`Authorization` header, answers 403. The user's IP restriction applies to a token login. The DocType import ran on migrate.
After each step look at `Error Log` for entries titled `Agent Access tool error`.

## 8. Clean up

Delete the `QA client`, the throwaway users and the role, switch the module off, and delete `~/.qa-assistant.json`.
