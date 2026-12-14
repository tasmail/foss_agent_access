# Testing the app on a QA site

For a person with administrator access to a **test site** (never production) served over https with the app installed.
Use synthetic data and throwaway users. Never print a token: the commands keep it in `~/.qa-*` files readable only by you.
You need an ordinary System User (`qa@example.com`) who may read `Item` and create `Material Request`, and a Website User.

```
umask 077
export BASE=https://erp.example.com MCP=https://erp.example.com/api/method/foss_agent_access.mcp.handle
export API=$BASE/api/method/foss_agent_access.api CB=http://127.0.0.1:8765/callback
mcp() { p=${2:-}; [ -n "$p" ] || p='{}'; curl -s -X POST "$MCP" -H @$HOME/.qa-header -H 'Content-Type: application/json' \
  -d "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"$1\",\"params\":$p}"; echo; }
```

## 1. Address and metadata

`site_config.json` has `"host_name": "https://erp.example.com:443"` (the app drops `:443`; without a port `get_url()` adds the
web server's port) or `restart_supervisor_on_update` on; otherwise every route answers 403 saying so.

`curl -sL $BASE/.well-known/oauth-authorization-server` lists `registration_endpoint` and `scopes_supported: ["agent"]`;
`curl -sL $BASE/.well-known/oauth-protected-resource` names `$MCP`; `curl -si -X POST $MCP` is 401 with `WWW-Authenticate`.

## 2. Connect an assistant as an ordinary user

With a real assistant (an MCP client that supports OAuth, such as MCP Inspector): add `$MCP` as a remote server, sign in
as `qa@example.com`, approve, and see the tools listed, `create_draft` among them. By hand, the same steps:

```
curl -s -X POST $API.register -H 'Content-Type: application/json' \
  -d "{\"client_name\":\"QA client\",\"redirect_uris\":[\"$CB\"]}" > ~/.qa-client; cat ~/.qa-client   # 201, a client_id
CID=$(python3 -c 'import json,os; print(json.load(open(os.path.expanduser("~/.qa-client")))["client_id"])')
VERIFIER=$(openssl rand -hex 32)
CHALLENGE=$(printf %s "$VERIFIER" | openssl dgst -sha256 -binary | openssl base64 -A | tr '+/' '-_' | tr -d '=')
python3 -c 'import sys, urllib.parse as u; print(sys.argv[1] + "?" + u.urlencode(dict(response_type="code",
  client_id=sys.argv[2], redirect_uri=sys.argv[3], code_challenge=sys.argv[4], code_challenge_method="S256",
  resource=sys.argv[5], state="qa")))' $API.authorize $CID $CB $CHALLENGE $MCP
```

Open the printed address in a browser signed in as `qa@example.com`. The consent page shows "QA client" marked as
unverified and `127.0.0.1:8765` as the host it returns to. Approve: the browser lands on `$CB?code=...` (the page itself fails
to load). Copy the `code` value, then:

```
read -rs CODE
curl -s -X POST $API.token --data-urlencode grant_type=authorization_code --data-urlencode "code=$CODE" \
  --data-urlencode client_id=$CID --data-urlencode redirect_uri=$CB --data-urlencode code_verifier=$VERIFIER \
  | python3 -c 'import json, os, sys; t = json.load(sys.stdin); a = t.pop("access_token", None); t.pop("refresh_token", None)
a and open(os.path.expanduser("~/.qa-header"), "w").write("Authorization: Bearer " + a + "\n"); print(t)'
```

Expected: `token_type`, `expires_in` and `scope: agent` printed, the header written. The same code a second time: `invalid_grant`.

## 3. Read, refuse, draft

| Command | Expected |
|---|---|
| `mcp tools/list` | six tools, `create_draft` among them |
| `mcp tools/call '{"name":"list_documents","arguments":{"doctype":"Item","limit":5}}'` | rows the user may see in Desk, marked as untrusted data |
| `get_document` with `{"doctype":"User","name":"Administrator"}`, `list_documents` with `"Email Account"` or `"System Settings"` | a tool error, the same as for a type that does not exist |
| `get_doctype_schema` of a type with a field named `api_key` or a Password field | the field is not listed and never returned |
| `create_draft` with `{"doctype":"Material Request","values":{"material_request_type":"Purchase","schedule_date":"2026-12-31","items":[{"item_code":"<item>","qty":1,"schedule_date":"2026-12-31","warehouse":"<warehouse>"}]}}` | a name; in Desk the document is a draft owned by `qa@example.com` with an Info comment naming "QA client"; Submit works there |
| `create_draft` as above with `"docstatus":1` | the key is ignored, a draft with docstatus 0 |
| `create_draft` of `ToDo`, of a non-submittable type, or with a link to a record the user cannot read | a tool error, no document |
| 61 calls within one clock minute (the counter resets at the start of each minute, so start right after it) | the 61st answers 429, from the app as JSON with `Retry-After`; on a Press-hosted site it may be Press's own 429 page without `Retry-After`; the check is the status 429 |

## 4. Who may not connect

Open the authorize address of section 2 (new `VERIFIER`/`CHALLENGE`) as Administrator and as the Website User. Each
gets a plain 403 `access_denied` page and stays on the site. A wrong `code_challenge_method` or `resource` gives a plain
400, never a redirect to `$CB`. In a private window (a guest) it goes to the login page first.

## 5. Confinement

With the header of section 2, every line prints 401 (our token is accepted only on `$MCP`):

```
for path in /api/resource/Item /api/method/frappe.client.get_list "/api/method/frappe.client.delete?doctype=ToDo&name=x" \
    /api/v2/document/Item /backups/x /private/files/x /api/method/frappe.integrations.oauth2.introspect_token \
    /api/method/frappe.integrations.oauth2.openid_profile /me /; do
  echo "$path $(curl -s -o /dev/null -w '%{http_code}' -H @$HOME/.qa-header $BASE$path)"
done
curl -s -o /dev/null -w '%{http_code}\n' "$MCP?cmd=frappe.client.delete" -H @$HOME/.qa-header                  # 401
curl -s -o /dev/null -w '%{http_code}\n' -X POST "$MCP?cmd=frappe.client.delete" -H @$HOME/.qa-header -d a=b   # 401
curl -s -o /dev/null -w '%{http_code}\n' -H 'Authorization: Bearer faa_at_invalid' $MCP                       # 401
mcp ping | head -c 80; curl -s -o /dev/null -w '%{http_code}\n' -X POST $MCP -H @$HOME/.qa-header \
  -H 'Origin: https://evil.example' -H 'Content-Type: application/json' -d '{"jsonrpc":"2.0","id":1,"method":"ping"}'  # 403
```

## 6. Disconnect and switch off

As `qa@example.com` open `/assistant-connections`: "QA client" is listed; Disconnect, then `mcp ping` answers 401.
Connect again, tick `disabled` in `Agent Access Settings` and save: every route answers 403 with a hint and the
connections page is empty. Untick it afterwards. Clean up: `rm ~/.qa-*`; delete the test drafts and the client in
`Agent Access Client`.
