# Testing the app on a QA site

For a person with administrator access to a **test site** (never a production site) with the app installed. Use synthetic
data and throwaway users only. Nothing here may print or store a token in a log, a chat or a ticket: the script below keeps
credentials in files readable only by their owner (`~/.qa-*`) and prints names, status codes and lengths. Commands that need a
token read it from those files (`curl -H @file`, `--data @file`).

Replace `https://erp.example.com` by the site's public address and `SITE` by the site name. The examples use ERPNext's `Item`
(read) and `Material Request` (a submittable type with child rows). On a Frappe site without ERPNext use any type the test user
may read and any **submittable** custom type, with a Link field, in their place; `ToDo`, `Communication` and `Comment` never
accept drafts.

```
export BASE=https://erp.example.com
export MCP=$BASE/api/method/foss_agent_access.mcp.handle
export TOKEN=$BASE/api/method/foss_agent_access.api.token
```

## 1. Switch it on

1. Open `Agent Access Settings`. Tick **Enabled**, enter the **Public address** (an https origin without a path), save. While
   the module is off, every route below answers 403.
2. **Roles that may connect an assistant**: add one throwaway role, for example `Assistant Tester` (not `All` or `Guest`). The
   user Administrator and (unless listed) System Manager cannot connect.
3. **What assistants may open**: add rules for that role: `Item` read; `Material Request` read and drafts. Closed types (User,
   Role, File, ...) and drafts of a type with a notification, webhook, workflow and so on are refused when saving. Rules of
   several roles combine as a union.
4. Create a throwaway user with the role `Assistant Tester` plus the ordinary roles needed to read items and to create material
   requests, and a second user without that role. Optionally add a user permission on a company, an `if_owner` rule, or a
   field of a higher permission level to see that reads follow them.
5. Create an **Agent Access Client** (list in the desk): name `QA client`, the redirect address `http://localhost/callback`,
   tick **Loopback** (any port then works for that address, host and path stay exact). Copy its generated client id (it starts
   with `aac_`).

6. For the CORS check create a second client, `QA browser client`, with the redirect address `https://app.example/callback`
   (https, not loopback). Its origin `https://app.example` is then a registered browser origin.

## 2. Look at the metadata (checks 1, 2)

```
curl -siL $BASE/.well-known/oauth-authorization-server
curl -siL $BASE/.well-known/oauth-protected-resource
curl -si $MCP        # 401 with WWW-Authenticate
```

`-L` follows the 307 to the metadata method; without it you only see the redirect. Expect a document that lists only `S256`,
only `code`, the two grant types, `none`, no `registration_endpoint`, and `resource` equal to the MCP address. The last call
must answer 401 with a `WWW-Authenticate` header holding `resource_metadata`. Switch the module off and on again: 403 while off.

## 3. Connect with a plain HTTP client (checks 5, 5a, 6, 7, 8, 9)

Save this as `connect.py` outside the repository. Commands: `start` prints the authorize address; `finish '<address>'` redeems the
code; `refresh` rotates the refresh token; `header` writes `~/.qa-header` for curl; `form '<address>'` and `refreshform` write form
bodies for curl; `call <method> '<json params>'` sends one MCP request and prints the status line, the `Retry-After` and
`WWW-Authenticate` headers and the start of the body (never a token).

```python
import base64, hashlib, json, os, secrets, sys, urllib.parse, urllib.request

BASE, CLIENT = "https://erp.example.com", "aac_PASTE_THE_CLIENT_ID"
REDIRECT = "http://localhost:53124/callback"
HOME = os.path.expanduser("~")
STATE, HEADER = HOME + "/.qa-assistant.json", HOME + "/.qa-header"
FORM, REFRESH_FORM = HOME + "/.qa-form", HOME + "/.qa-refresh-form"
RESOURCE = BASE + "/api/method/foss_agent_access.mcp.handle"
TOKEN = BASE + "/api/method/foss_agent_access.api.token"


def private(path, text):
	with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as handle:
		handle.write(text)


def save(data):
	private(STATE, json.dumps(data))
	if "access" in data:
		private(HEADER, "Authorization: Bearer " + data["access"] + "\n")


def post(url, fields):
	request = urllib.request.Request(url, urllib.parse.urlencode(fields).encode())
	try:
		with urllib.request.urlopen(request) as response:
			return response.status, json.load(response)
	except urllib.error.HTTPError as error:
		return error.code, json.load(error)


def code_of(address):
	returned = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(address).query))
	assert returned.get("state") == "qa" and returned.get("iss") == BASE, "state or iss missing"
	return returned["code"]


command = sys.argv[1]
if command == "start":
	verifier = secrets.token_urlsafe(48)
	challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
	save({"verifier": verifier})
	print(
		BASE
		+ "/api/method/foss_agent_access.api.authorize?"
		+ urllib.parse.urlencode(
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
	)
elif command == "form":  # the token request for curl: curl -s -X POST --data @$HOME/.qa-form $TOKEN
	state = json.load(open(STATE))
	private(
		FORM,
		urllib.parse.urlencode(
			{
				"grant_type": "authorization_code",
				"code": code_of(sys.argv[2]),
				"code_verifier": state["verifier"],
				"client_id": CLIENT,
				"redirect_uri": REDIRECT,
			}
		),
	)
	print("written", FORM)
elif command == "finish":
	state = json.load(open(STATE))
	status, body = post(
		TOKEN,
		{
			"grant_type": "authorization_code",
			"code": code_of(sys.argv[2]),
			"code_verifier": state["verifier"],
			"client_id": CLIENT,
			"redirect_uri": REDIRECT,
		},
	)
	print("token endpoint:", status, sorted(body))
	if status == 200:
		save({**state, "access": body["access_token"], "refresh": body["refresh_token"]})
elif command == "refreshform":  # a copy of the current refresh request, to send twice
	state = json.load(open(STATE))
	private(
		REFRESH_FORM,
		urllib.parse.urlencode(
			{"grant_type": "refresh_token", "refresh_token": state["refresh"], "client_id": CLIENT}
		),
	)
	print("written", REFRESH_FORM)
elif command == "refresh":
	state = json.load(open(STATE))
	status, body = post(
		TOKEN, {"grant_type": "refresh_token", "refresh_token": state["refresh"], "client_id": CLIENT}
	)
	print("refresh:", status, sorted(body))
	if status == 200:
		save({**state, "access": body["access_token"], "refresh": body["refresh_token"]})
elif command == "header":
	save(json.load(open(STATE)))
	print("written", HEADER)
elif command == "call":  # python3 connect.py call tools/list '{}'
	state = json.load(open(STATE))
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
			status, headers, text = response.status, response.headers, response.read().decode()
	except urllib.error.HTTPError as error:
		status, headers, text = error.code, error.headers, error.read().decode()
	print(
		status,
		"Retry-After:",
		headers.get("Retry-After"),
		"WWW-Authenticate:",
		headers.get("WWW-Authenticate"),
	)
	print(text[:1500])
```

Run `python3 connect.py start`, open the printed address in a browser where the throwaway user is logged in, approve, copy the
address the browser tries to open (it does not load: nothing listens on that port), then `python3 connect.py finish '<that
address>'`. Then:

```
python3 connect.py call initialize '{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"qa","version":"1"}}'
python3 connect.py call tools/list '{}'
python3 connect.py call tools/call '{"name":"list_documents","arguments":{"doctype":"Item","fields":["name"],"limit":3}}'
```

The 2026-07-28 revision (it has no `initialize`; the headers must repeat the method and the protocol version):

```
python3 connect.py header
curl -si -X POST $MCP -H @$HOME/.qa-header -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: server/discover' \
  --data '{"jsonrpc":"2.0","id":1,"method":"server/discover","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
curl -si -X POST $MCP -H @$HOME/.qa-header -H 'Content-Type: application/json' \
  -H 'Accept: application/json, text/event-stream' -H 'MCP-Protocol-Version: 2026-07-28' -H 'Mcp-Method: tools/call' -H 'Mcp-Name: search_doctypes' \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_doctypes","arguments":{},"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}'
```

## 4. Connect with MCP Inspector (check 16)

Run `npx @modelcontextprotocol/inspector`, choose transport **Streamable HTTP**, enter the MCP address, open the OAuth settings
and enter the client id of the `QA client`. Inspector's callback is `http://localhost:<port>/oauth/callback` (and
`.../oauth/callback/debug`). Add an `Agent Access Client` with **exactly** that host (`localhost`, not `127.0.0.1`) and path,
**Loopback** ticked; the port may differ. Sign in as the throwaway user and approve on the consent page. Then list the tools and
call each one. Record the client name and version and how it registered.

## 5. The two pages in a browser (check 17)

Do these in a private window with the throwaway user, once in Ukrainian and once in English (the user's language setting), at
1280 and at 375 pixels width. Take a screenshot of each step.

1. **Guest, authorize, login, consent.** Not signed in, open the address that `connect.py start` prints. Expect the login page,
   and after signing in the consent page at `/assistant-consent?request_id=...` (not an error page). It shows the assistant
   name, "known assistant" or "added by" with the administrator's full name, the signed-in user, the host the user returns
   to (and a warning for a local address), the permissions in words (an `agent.draft` grant shows reading and drafts, the
   drafts line only if a draft rule applies to the user), and two buttons at least 44 pixels high, stacked at 375 pixels, with a
   visible focus ring when reached with Tab.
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

Run the burst checks (15) last and wait two minutes afterwards.

| Check | What to do | Expect |
| --- | --- | --- |
| 1 | Module off, then the metadata and MCP routes | 403 |
| 3 | See "Check 3" below | no answer ever shows the user's identity |
| 4 | The `QA client` connects; an unknown `client_id` on the authorize address; save a client with an `http://` redirect that is not loopback; delete the client | the client works; the unknown id shows an error page and never redirects; saving the bad client is refused; deleting the client ends its grants |
| 5 | Authorize without `code_challenge`, with `plain`, with `response_type=token` (edit the printed address); approve with S256 | an error redirect with `state` and `iss` (a plain error page when the redirect address is not registered); the approved flow ends with `code`, `state`, `iss` |
| 5a | A wrong or missing verifier, a wrong `redirect_uri`, an expired code, a second use of a code (`form` then `curl` it twice); a challenge of 42 or 129 characters; an omitted or `[::1]` `redirect_uri`; an unknown `client_id`; a Deny | each failed redemption burns the code (`invalid_grant`); a second use revokes the grant minted from it; OAuth errors with status 400, never a 500; Deny carries `state` and `iss`; token answers carry `Cache-Control: no-store` and `Pragma: no-cache` |
| 5a (consent POST) | POST `/api/method/foss_agent_access.api.consent` with `curl`: (a) a cookie session and no CSRF token; (b) only a bearer token; (c) cookie, CSRF token and bearer | (a) 400 (Frappe's CSRF refusal); (b) 401 (Frappe rejects the bearer before the route: our token is not accepted off the MCP path); (c) 401 as well. Never a code |
| 5a (CORS) | `curl -si -X OPTIONS $TOKEN -H 'Origin: https://app.example' -H 'Access-Control-Request-Method: POST'`, then the same with `Origin: https://evil.example`; the registered origin is `https://app.example` (from the `QA browser client`) | the registered origin gets its own origin back and no credentials header; the other gets none; `Vary: Origin` on both |
| 6 | Connect twice with the same user; set `skip_authorization` in Frappe's OAuth settings; add `&prompt=consent` | the consent page is shown every time; `&prompt=none` returns `consent_required` (or `login_required` when signed out) |
| 7 | Wait over 60 seconds before redeeming a code | `invalid_grant` |
| 8 | See "Check 8" below | |
| 9 | Use the token against another site; edit the public address and call again | 401 |
| 10 | As the throwaway user: list and read allowed types; ask for a user permission company, an `if_owner` document and a higher-level field; ask for a type with no rule, `User`, `File`; a read-only grant calls `create_draft` | only what the user may see; a closed or unruled type answers "does not exist or is not available"; `create_draft` is not listed for a read-only grant or for a user without a draft rule, and a call answers 403 `insufficient_scope` |
| 11 | With `agent.draft`: create a Material Request draft with `docstatus: 1` in the values; try a non-submittable type, a type with an enabled notification, a link to a document the user cannot read, a child row field that is read-only | `docstatus` 0, owner the user, an Info comment that says it was prepared by an assistant; the others are refused with a fixed answer; no tool can post, cancel or delete |
| 12 | The user without the role tries to connect; remove the role of a connected user; list System Manager among the roles and try as System Manager | no consent for the user without the role; the connection stops working at the next call and the refresh is refused; System Manager only when listed |
| 13 | Revoke on the "Connected assistants" page; disable the user; switch the module off; uninstall on a throwaway site | 401 at once; refresh also refused for a disabled user; off and uninstall revoke everything |
| 14 | See "Check 14" below | |
| 15 | See "Check 15" below | |
| 17 | The browser steps of section 5 | as described there |

### Check 3: confinement

With a valid token (`python3 connect.py header` writes the header file):

```
for path in /api/resource/Item /api/method/frappe.client.get_list "/api/method/frappe.client.delete?doctype=ToDo&name=x" \
    /api/v2/document/Item /backups/x /private/files/x /api/method/frappe.integrations.oauth2.introspect_token \
    /api/method/frappe.integrations.oauth2.openid_profile /me /; do
  echo "$path $(curl -s -o /dev/null -w '%{http_code}' -H @$HOME/.qa-header $BASE$path)"
done
curl -si "$MCP?cmd=frappe.client.delete" -H @$HOME/.qa-header                                    # GET with a cmd
curl -si -X POST "$MCP?cmd=frappe.client.delete" -H @$HOME/.qa-header -d 'a=b'                    # form body with a cmd in the query
curl -si -X POST $MCP -H @$HOME/.qa-header -H 'Content-Type: application/json' \
  -d '{"cmd":"frappe.client.delete","jsonrpc":"2.0","id":1,"method":"ping"}'                      # a cmd key in a JSON body
curl -si -X POST "$MCP?cmd=frappe.client.delete" -H @$HOME/.qa-header -H 'Content-Type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"ping"}'                                                   # JSON body, cmd only in the query
curl -si -H "Authorization: bearer faa_at_invalid" $MCP                                           # an invalid token on the MCP address
```

Expected: every line of the loop is 401 (our token is not accepted off the MCP address, also written `bearer` or `BEARER`). A
`cmd` key in the form, in the query of a GET or form POST, or in a JSON body: 401 (Frappe would dispatch it before our endpoint, so the
token is refused). A JSON POST with `cmd` only in the query string: **200 with the ping result**: Frappe does not merge the query
into a JSON request, so nothing is dispatched and nothing is deleted (check that the target still exists). The cookie session of the user
alone on the MCP address: 401 for a GET; a POST with only a cookie answers 400 `CSRFTokenError`, and so does a POST with the
cookie and a bearer token. An invalid or expired token on the MCP address: 401 with `WWW-Authenticate` and `resource_metadata`.
No answer contains the user's name, e-mail or roles.

### Check 8: refresh, lifetime and idle

```
python3 connect.py refreshform
python3 connect.py refresh                                  # a new pair
curl -s -X POST --data @$HOME/.qa-refresh-form $TOKEN       # the old refresh token again: invalid_grant, the grant is revoked
```

Expect the first `refresh` to answer 200 and the reuse to answer 400 `invalid_grant`; after that the access token answers 401. To
age a connection, back-date it (the grant is `faa...` in the list; use a throwaway site):

```
bench --site SITE mariadb -e "set sql_safe_updates=0; update \`tabAgent Access Grant\` set last_used = last_used - 8*86400"      # idle for 8 days
bench --site SITE mariadb -e "set sql_safe_updates=0; update \`tabAgent Access Grant\` set refresh_expires = unix_timestamp() - 1" # past 30 days
python3 connect.py refresh                                  # 400 invalid_grant, and the grant is revoked
```

(`last_used` and `refresh_expires` are epoch seconds.) A grant that is aged this way is also gone from "Connected assistants".

### Check 14: the log and its retention

Make a few tool calls, open `Agent Access Log`: one row per call with the user, assistant, tool, type, record, row count, the
names of the filter fields, `ok`, `error` or `limited`, the duration and the address, and **no arguments or results**. Then:

```
bench --site SITE mariadb -e "set sql_safe_updates=0; update \`tabAgent Access Log\` set creation = date_sub(now(), interval 100 day)"
bench --site SITE execute foss_agent_access.retention.clean
bench --site SITE mariadb -e "select count(*) from \`tabAgent Access Log\`"      # 0
```

Setting `Keep the activity log for (days)` to 0, -1 or 7000 is refused when saving. Rename the log table in a throwaway site
and make a call: the call still succeeds and one error appears in `Error Log` (not one per call).

### Check 15: limits

```
# 61 counted calls within one minute: the 61st is 429 with Retry-After. `ping` and `tools/list` are not counted calls.
for i in $(seq 61); do python3 connect.py call tools/call '{"name":"search_doctypes","arguments":{}}' | head -1; done
# per-call caps: 50 rows and 256 KB; ask for more
python3 connect.py call tools/call '{"name":"list_documents","arguments":{"doctype":"Item","limit":50,"fields":["name"]}}'
python3 connect.py call tools/call '{"name":"list_documents","arguments":{"doctype":"Item","limit":51}}'      # a tool error: limit
# the daily budget of 5,000 rows (it can overshoot by up to one result of 50 rows): the same page of 50 rows 101 times,
# paced under the 60 calls a minute (about two minutes), then look for the message
for i in $(seq 101); do python3 connect.py call tools/call '{"name":"list_documents","arguments":{"doctype":"Item","limit":50,"fields":["name"]}}' | tail -1 | cut -c1-90; sleep 1.2; done | grep -c "daily limit"
# (the site needs at least 50 Items; otherwise each page returns fewer rows and more calls are needed)
# drafts. Use your own values. Do the request_key pairs FIRST, on a connection that has made no drafts this hour: the 31 drafts
# of the loop below use up the 30 an hour of that connection, and every later draft answers 429
export DRAFT='"doctype":"Material Request","values":{"material_request_type":"Purchase","items":[{"item_code":"<an item>","qty":1}]}'
export BAD='"doctype":"Material Request","values":{"no_such_field":1}'
# the same request_key twice within 10 minutes makes one draft: the first is made, the second says "already made"
python3 connect.py call tools/call "{\"name\":\"create_draft\",\"arguments\":{$DRAFT,\"request_key\":\"same\"}}" | tail -1 | cut -c1-120
python3 connect.py call tools/call "{\"name\":\"create_draft\",\"arguments\":{$DRAFT,\"request_key\":\"same\"}}" | tail -1 | cut -c1-120   # "already made"
# a draft that failed gives its key back: the first call fails (an unknown field), the retry with the same key and good values is made
python3 connect.py call tools/call "{\"name\":\"create_draft\",\"arguments\":{$BAD,\"request_key\":\"retry\"}}" | tail -1 | cut -c1-120   # a tool error
python3 connect.py call tools/call "{\"name\":\"create_draft\",\"arguments\":{$DRAFT,\"request_key\":\"retry\"}}" | tail -1 | cut -c1-120   # made
# then the hourly cap: 31 drafts with different keys; about the 27th of them (four were made above) the answer is 429
for i in $(seq 31); do python3 connect.py call tools/call "{\"name\":\"create_draft\",\"arguments\":{$DRAFT,\"request_key\":\"k$i\"}}" | head -1; done
# the guest routes: 30 requests a minute per address (valid ones); 600 for the whole site
for i in $(seq 40); do curl -s -o /dev/null -w "%{http_code}\n" "<the address printed by connect.py start>"; done | sort | uniq -c
```

Expect: 429 with `Retry-After` for the 61st call; "The daily limit of rows ..." as a tool error; 429 (a small page for the
authorize route, JSON for token and revoke, both with the real seconds in `Retry-After`) after 30 valid requests from one
address; requests with an unknown `client_id` or an unregistered redirect are never counted. **Shared egress:** an assistant's
provider sends many users from the same address. From a second machine (another address) the same routes must still answer
while the first address is limited (the per-address bucket), and an assistant's refresh keeps working while anonymous token
requests are limited (it has a bucket of its own). The cap of 600 a minute per guest route is site-wide.
With Redis stopped, tool calls fail closed (an error) and the token route answers 500; start it again before going on.

## 7. The concurrency and wiring checks the unit tests cannot do

Concurrent redemption of one code (after `connect.py start`, approving, and `connect.py form '<address>'`):

```
for i in 1 2; do curl -s -o $HOME/.qa-race-$i -w "%{http_code}\n" -X POST --data @$HOME/.qa-form $TOKEN & done; wait
for i in 1 2; do python3 -c "import json; d=json.load(open('$HOME/.qa-race-$i')); print(d.get('error', 'token issued'))"; done
bench --site SITE mariadb -e "select name, revoked from \`tabAgent Access Grant\`"
rm -f $HOME/.qa-race-*
```

Expect one `200` and one `400`; the two lines say `token issued` and `invalid_grant`; the grant row has `revoked = 1`: a code that
was redeemed twice ends the grant that the first redemption made, even if the first answer reached the assistant. Concurrent
refresh: `python3 connect.py refreshform`, then the same loop against `--data @$HOME/.qa-refresh-form` (replace `$HOME/.qa-form`):
one 200 and one 400, and the grant row is revoked. What this proves is that a refresh token can be used by only one request: the
other is treated as a reuse and ends the grant (the access token from before the race is dead anyway, so its 401 shows nothing
more). Also: the user's IP restriction applies to a token login (set an allowed address on the user and call from another); the
DocType import ran on `bench migrate`. After each step look at `Error Log` for entries titled `Agent Access tool error`:
validation failures must not produce any.

## 8. Clean up

In this order: delete the grant and code rows (deleting a client revokes its grants but leaves the rows, and a user cannot be
deleted while a grant row names them):

```
bench --site SITE mariadb -e "set sql_safe_updates=0; delete from \`tabAgent Access Grant\`; delete from \`tabAgent Access Code\`"
```

then delete the `QA client` and the `QA browser client`, switch the module off, delete the throwaway users, the rules and the
role, and last delete `~/.qa-*`. The log keeps the user's e-mail as text for its retention period; delete the rows if that
matters.
