# foss_agent_access

AI Assistant Access («Доступ для ШІ-помічників»): a Frappe v15 and v16 app that makes the site a remote MCP server with its own
OAuth 2.1 authorization, so that every user can connect their own AI assistant to their own account.

## What it does

- **Works once installed.** The site's address (`frappe.utils.get_url()`) is the issuer and the base of the MCP URL
  `/api/method/foss_agent_access.mcp.handle`. `get_url()` adds the web server's port unless the bench restarts by
  supervisor or systemd: set `host_name` in `site_config.json` to `https://<the site's domain>:443` (the `:443` is dropped)
  or turn on `restart_supervisor_on_update`. An address that is not https or carries a port makes every route answer 403.
  `Agent Access Settings` has one field, `disabled`: setting it switches everything off and revokes all connections.
  Removing the app revokes them too.
- **Who may connect:** any enabled System User except Administrator. Website users and guests never.
- **Connecting:** the assistant registers itself (RFC 7591, public clients with PKCE S256 only; https or loopback redirect
  addresses in ASCII, no percent-encoded host, a loopback port may change) and sends the user to a consent page. The page shows the assistant's
  name as unverified and the host it returns to. Only the user's decision sends the browser back to the assistant; every
  error before it is a plain error page. One scope, `agent`. When 10,000 clients are registered, clients without a live connection
  are deleted to make room: after a day if they never connected, after 30 days otherwise.
- **Reading:** `search_doctypes`, `get_doctype_schema`, `list_documents`, `get_document`, `count_documents`, as the user,
  through Frappe's own permissions. Never open, whatever the user's rights: the fixed denylist in `policy.py` (users, roles,
  permissions, scripts, files, communications, the OAuth and own tables, the Core, Integrations, Email and Custom modules,
  settings and child tables), Password fields and fields whose name looks like a secret (`secret`, `token`, `password`,
  `credential`, `api_key`, `access_key`, `consumer_key`, `encryption_key`, `auth_key`, `app_key`, `private_key`, also
  without `_`). Results are capped (50 rows, 10 filters, 256 KB) and marked as untrusted data.
- **Writing:** only `create_draft`: a draft (docstatus 0) of a submittable type the user may create, only writable fields,
  every linked document readable by the user (for a Dynamic Link, the document it names, of a type the read tools open),
  refused when a notification that can act on a draft (New, Save, Method, Custom, Days Before or After; not Submit or
  Cancel, nor Value Change, which does not fire on a plain insert but can when a controller's after_insert saves the
  document again), webhook, assignment rule, server script, workflow, energy point rule or milestone tracker is enabled
  for the type, never ToDo, Communication or Comment. The draft gets an Info comment naming the assistant and the user.
  The user confirms it by submitting it in Desk. No tool submits, cancels, changes or deletes a document.
- **The user's page** `/assistant-connections` lists the connected assistants with Disconnect (also in the portal menu).
- **Log:** every tool call writes a row to `Agent Access Log` (user, assistant, tool, type, record, row count, filter
  field names, outcome, duration, address), never the arguments, filter values or the result. A failing write never
  fails the call; the Error Log gets its exception type. Log Settings deletes rows after 90 days.
- **Limits:** 60 tool calls a minute per user and assistant; over it the endpoint answers 503 with `Retry-After` and a
  JSON-RPC error (not 429, which some proxies replace with their own page, losing `Retry-After`). Frappe's rate limiter on the guest routes (30 a minute per
  address for authorize, token and revoke, 20 registrations an hour per address; over it Frappe answers 429 with its own
  JSON error and no `Retry-After`).
- **Protocol:** MCP over Streamable HTTP with JSON responses, revisions 2025-06-18, 2025-11-25 and 2026-07-28 (not
  2025-03-26, which needs JSON-RPC batches); no sessions, no SSE, no batches. The `Origin` header must be absent or the site itself.

## Security decisions

- Our own endpoints and tables; Frappe's OAuth is not used. Tokens and codes are 256-bit random strings stored as SHA-256
  hashes. Codes live 60 seconds and work once; access tokens live one hour; refresh tokens rotate at every use, a reused one
  revokes the grant, and a grant ends after 30 days or 7 idle days.
- Our token is accepted only on the MCP endpoint path (`auth.strip_bearer`, `auth.authenticate`); every other route answers
  401 to it. `tests/test_surface.py` lists the allowed routes.
- The consent POST needs the browser session and its CSRF token and refuses an `Authorization` header; the pages are never
  framed or cached.

How to check it all on a test site: `docs/qa-test.md`.

## Development

Frappe v15 and v16. Unit tests need no bench: `pip install ruff==0.17.3 pytest==9.2.0 pytest-cov==7.1.0 tomli`, then
`ruff check . && ruff format --check . && pytest --cov`. `tests/integration` runs in CI on a real bench (Frappe 15 and Frappe 16, MariaDB,
Redis); on your own throwaway site: `FAA_SITE=<site> FAA_SITES_PATH=<bench>/sites python -m pytest
apps/foss_agent_access/tests/integration` from the `sites` folder. Rules for contributors: `AGENTS.md`.

## Licence

Copyright (c) 2026 Andrii Tkachenko. Licensed under the GNU AGPL-3.0-or-later; versions released before this change remain available under the MIT licence they were published with. See `LICENSE`.
No code is copied from other projects.
