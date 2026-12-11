# foss_agent_access

AI Assistant Access («Доступ для ШІ-помічників»): a planned Frappe v15 app that lets users connect their own AI assistants to
their own ERPNext account.

Status: **not usable yet, nothing is installed on any site.** Built so far: the skeleton, and the OAuth layer (work package
A2): the settings switch (off by default), the tables for clients, grants and codes, the pinned list of known assistants (empty)
and clients an administrator adds, the metadata documents (RFC 9728, RFC 8414) with their well-known paths, the authorization
endpoint handing over to the consent page, the token endpoint with refresh rotation and reuse detection, revocation, CORS for registered
browser origins, and token confinement: our access token is accepted on the MCP endpoint path only, where the MCP endpoint (work package
A3, below) serves read tools and a draft tool; the consent and "Connected assistants" pages are website pages (A5). The log and the limits are in
place (A6). Still missing: everything outside this repository (release, documentation, marketplace listing).

The plan, the decisions and the work packages are in `docs/mcp/plan.md` of the infrastructure repository `tasmail/erpnext-infra`.
Built here: work packages A1, A2, A3 and A5. The policy table and drafts (A4), the log and limits (A6) and everything outside
this repository are not part of this branch.

## MCP endpoint and read tools (work package A3)

The MCP endpoint (`/api/method/foss_agent_access.mcp.handle`) speaks Streamable HTTP with JSON responses and JSON-RPC 2.0, for
the protocol revisions 2025-11-25 (with `initialize`) and 2026-07-28 (`server/discover`, request metadata and headers, as
Frappe v16's own MCP endpoint does it). There is no session, no GET stream, no SSE and no batch. It checks the `Origin`
(the site itself or a registered assistant origin), the scope of the grant and the request, then runs a tool as the grant's
user through Frappe's permission-aware calls.

Read tools: `search_doctypes`, `get_doctype_schema`, `list_documents`, `get_document`, `count_documents`. Rules:
a hard denylist of types that is never open (`policy.py`: users and roles, permissions, server and client scripts, settings,
files, communications, the OAuth and own tables, and every type of the Core, Integrations, Email and Custom modules, every
settings type and child table), externally authored content (Issue, Lead) closed by default, secrets and layout fields never
returned, field names and operators from fixed lists (no free-text SQL), at most 50 rows, 10 filters and 256 KB per result,
long texts cut (a result always holds its first row and says where to continue with `next_start`), results marked as untrusted data, Password fields of child tables removed too.
Malformed JSON in a request body never reaches the endpoint: Frappe answers it with its own error page before any hook runs, so
the JSON-RPC parse error covers only invalid UTF-8 and an empty body. A missing, closed and unreadable type give the same answer.

## Policy and drafts (work package A4)

Nothing is open until the administrator allows it in `Agent Access Settings`: the roles that may connect an assistant (empty:
nobody; the user Administrator never; System Manager only if listed), and the rules `role / document type / read / drafts`.
A type is readable through a connection only when a rule of one of the user's roles allows it, on top of Frappe's own
permissions for that user and the closed types above (which no rule can open; saving a rule for one is refused). The same
check runs when the user connects, when a token is refreshed and on every call, so removing a role ends the connection.

The tool `create_draft` creates a draft (docstatus 0, owned by the user, named by Frappe) of a **submittable** type that a draft
rule allows, through Frappe's normal permission path, and only when the connection has the `agent.draft` scope; without the
scope the tool is not listed and a call answers 403 with `insufficient_scope`. `docstatus`, `owner`, `name`, the naming series
and child-row bookkeeping are ignored; only writable fields are accepted. Types whose insert has known external effects
(ToDo, Communication, Comment) and types with an enabled notification, webhook, assignment rule, server script or workflow are
refused at every call. Effects of other apps' document events cannot be detected: say "drafts can trigger the rules your site
already has for new documents", not "never sends mail". No tool posts, cancels, changes or deletes a document.

## The user's pages (work package A5)

Two Frappe website pages in the site shell, Ukrainian and English (`translations/uk.csv`; a test checks that every text has a
translation): `/assistant-consent` (opened by the authorization route with the request id; shows the assistant's name and who
vouches for it, the signed-in user, where the user returns to, a warning for a local callback, the permissions in plain words,
and Approve and Deny, which post to the consent route with the CSRF token) and `/assistant-connections` (the user's own
connected assistants with Disconnect). Both send a guest to the login page first (and back to the same address after login), show nothing to anyone but the user the
request or the grant belongs to, print every value escaped, and are never framed, cached or leaked by referrer. Disconnect
posts to a route with the same guard as the consent POST (a browser session with a CSRF token, no `Authorization` header) and
revokes only the user's own grants. Removing the app revokes every grant (`before_uninstall`). The connections page is linked in the portal menu
and from the settings form (a button for desk users). A consent POST that fails (the request expired, was used already,
the module was switched off) goes back to the consent page, which says so in words. A stale CSRF token is refused by
Frappe itself with its own page.

## Log and limits (work package A6)

Every tool call writes one row to `Agent Access Log` (user, assistant, tool, type, record name, number of rows, the names of
the filter fields, `ok`, `error` or `limited`, duration, client address): never the arguments, the filter values or the
result. System Manager can read and delete rows; a daily job deletes rows older than the retention (a setting, 90 days by
default). Our own counters in the cache, since Frappe's rate limiter keys only on the address or a form field: 60 tool calls a
minute per user and assistant (429 with `Retry-After`), 5,000 returned rows a day per connection (a failed tool result), and
120 requests a minute per guest route (authorize, token, revoke) for the whole site (429). Listing the tools and pinging are
not calls. The numbers are constants in `config.py`.

How to test it all on a site: `docs/qa-test.md`.

## OAuth layer: decisions worth knowing

- Everything is off until an administrator enables it in `Agent Access Settings` with an https public address; every route
  answers 403 before that, and switching off revokes all grants.
- Our own endpoints and tables; Frappe's OAuth endpoints and tables are not used, and Frappe accepts none of our tokens.
  Tokens and codes are `faa_...` strings of 256 random bits, stored as SHA-256 hashes only.
- Authorization codes live 60 seconds, work once, and are bound to client, redirect URI, PKCE challenge, resource and user;
  any failed redemption burns the code and a second use revokes the grant minted from it. PKCE S256 only.
- Access tokens live one hour. A refresh token is rotated at every use; the grant ends 30 days after it was made (absolute)
  or after 7 days without a refresh. Using a refresh token that is not the current one revokes the grant. There is no grace
  window for a retried refresh: a client that lost the response has to connect again.
- A refresh of a disabled user is refused and revokes the grant; a call with a token of a disabled user is refused. When the
  client is no longer known (a pinned entry dropped, an administrator's client deleted) every call is refused, a refresh
  answers `invalid_request`, and deleting an administrator's client also revokes its grants.
- Only the last 64 used refresh tokens of a grant are remembered for reuse detection. An older one is still refused (only the
  current token is accepted) but no longer revokes the grant.
- A client that attaches our access token to every request as a default bearer header breaks on the other routes of the site:
  Frappe answers 401 there (and may clear the session cookie), by design of the confinement.
- `prompt=none` is answered with `login_required` or `consent_required`: consent is always asked.
- Pending consent requests live 10 minutes in the cache; a consent POST needs the logged-in browser session, its CSRF token
  and the request id, and is refused when the request carries an `Authorization` header.
- `last_used` of a grant means "last issued or refreshed", not "last call".

## QA pass required before any deploy

CI has no bench. The files that import Frappe (`api.py`, `mcp.py`, the DocType controllers, the hooks wiring) are not run by
CI, and `store.py` is tested only against a recorder of the database, so the following must be checked on a site first:

- two concurrent redemptions of one code: one succeeds, the other gets `invalid_grant`, and the grant is revoked;
- two concurrent refreshes with the same token: the same outcome;
- a consent POST with a cookie session and no CSRF token answers 403; with an `Authorization` header it answers 403;
- `frappe.db._cursor.rowcount` after an `UPDATE` is the number of changed rows on the database in use;
- the DocType JSON imports on `migrate`, and `Prompt` naming accepts a preset name;
- the user's IP restriction applies to a token login (`restrict_ip`).

Notes: the switch-off revoke runs when the settings form is saved (`doc.save`); `frappe.db.set_single_value` on `enabled` bypasses
it. The unit tests run on Python 3.10 and 3.11; a Frappe 15.130 bench itself needs Python 3.11, so this repository does not
claim 3.10 for the whole app. CORS is allowed only from the https origins of the registered redirect addresses.

## Licence and attribution

MIT, see `LICENSE`. No code is copied from other projects so far; if any is, its source and licence are named here.

## Development

Frappe v15 only (`frappe>=15,<16` is declared for bench in `pyproject.toml`, not as a pip dependency). Unit tests need no bench:

```
pip install ruff==0.17.3 pytest==9.2.0 pytest-cov==7.1.0 tomli
ruff check . && ruff format --check .
pytest --cov
```

The files that import Frappe (the permission-aware backend, the store, the DocTypes) are tested in a second CI job on a real
bench (Frappe 15, MariaDB, Redis, Python 3.11): `tests/integration` creates its own document types, roles and users
(`Faa ...`) and calls the real backend as different users: a user permission, an `if_owner` rule, a permlevel field, Password
fields and child tables, and the OAuth store: the whole flow, two concurrent redemptions of one code and two concurrent refreshes,
the switch-off revoke, the DocType import, `Prompt` naming and `rowcount`. To run them on your own bench:
`FAA_SITE=<site> FAA_SITES_PATH=<bench>/sites python -m pytest apps/foss_agent_access/tests/integration` from the `sites`
folder (a throwaway site only: the tests insert documents and commit).

The rules for contributors are in `AGENTS.md`.
