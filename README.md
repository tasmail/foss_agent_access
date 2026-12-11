# foss_agent_access

AI Assistant Access («Доступ для ШІ-помічників»): a planned Frappe v15 app that lets users connect their own AI assistants to
their own ERPNext account.

Status: **not usable yet, nothing is installed on any site.** Built so far: the skeleton, and the OAuth layer (work package
A2): the settings switch (off by default), the tables for clients, grants and codes, the pinned list of known assistants (empty)
and clients an administrator adds, the metadata documents (RFC 9728, RFC 8414) with their well-known paths, the authorization
endpoint with a minimal consent page, the token endpoint with refresh rotation and reuse detection, revocation, CORS for registered
browser origins, and token confinement: our access token is accepted on the MCP endpoint path only, where a protected stub answers
401 or `{}`. Not built: the MCP protocol and the tools, the policy and role check, the designed consent and "Connected assistants"
pages, the log and the request limits.

The plan, the decisions and the work packages are in `docs/mcp/plan.md` of the infrastructure repository `tasmail/erpnext-infra`.
The skeleton is work package A1; everything else in the plan is not built.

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
- A refresh or a call fails (and a refresh revokes the grant) when the user is disabled or the client is no longer known.
- The consent page is a minimal placeholder (English only); the designed page comes with a later work package.
- Pending consent requests live 10 minutes in the cache; a consent POST needs the logged-in browser session, its CSRF token
  and the request id, and is refused when the request carries an `Authorization` header.
- Not covered by CI: the files that import Frappe (`api.py`, `mcp.py`, `store.py`, the DocType controllers) need a bench.

## Licence and attribution

MIT, see `LICENSE`. No code is copied from other projects so far; if any is, its source and licence are named here.

## Development

Frappe v15 only (`frappe>=15,<16` is declared for bench in `pyproject.toml`, not as a pip dependency). Unit tests need no bench:

```
pip install ruff==0.17.3 pytest==9.2.0 pytest-cov==7.1.0 tomli
ruff check . && ruff format --check .
pytest --cov
```

The rules for contributors are in `AGENTS.md`.
