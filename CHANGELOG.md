# Changelog

## Unreleased

- Frappe 16: the "Agent Access" module is on the ERPNext rail (a `Dock` mounted on ERPNext); uninstall removes it.

- The licence is now AGPL-3.0-or-later; releases published before this change stay under MIT.

- The call limit of the MCP endpoint answers 503 with `Retry-After` instead of 429, which some proxies replace with
  their own page.

- Simplified. After the update the module is enabled: `disabled` is the only setting and the address is the site's own
  (set `host_name`). Any enabled System User except Administrator may connect; one scope `agent`; read access is the
  user's own permissions minus a fixed denylist and secret-named fields; `create_draft` for submittable types, confirmed by
  Submit in Desk; dynamic client registration (RFC 7591) replaces the hand-added clients and the known-assistants list; the
  rules, roles and redirect URI tables, CORS, the row and draft budgets and the retention job are gone (Log Settings keeps
  the log 90 days); MCP revisions 2025-06-18, 2025-11-25 and 2026-07-28.

- Log and limits (A6): `Agent Access Log` without arguments or results, a daily retention job, per-user call limits, a daily
  row budget per connection, site-wide caps on the guest routes; `docs/qa-test.md`.

- Policy and drafts (A4): the policy table and the roles that may connect (in the settings), `create_draft`, scope enforcement
  with `insufficient_scope`, the call-time check for types with external effects.

- Pages (A5): the consent page and "Connected assistants" as website pages in Ukrainian and English, a Disconnect route,
  security headers for the pages, a portal menu link, revoke of every grant on uninstall.

- MCP (A3): the MCP endpoint (JSON-RPC over Streamable HTTP, revisions 2025-11-25 and 2026-07-28) replaces the stub, with
  the read tools `search_doctypes`, `get_doctype_schema`, `list_documents`, `get_document`, `count_documents`, the denylist and
  the tool-layer limits.

- OAuth, part two (A2b): the authorization, consent, token and revoke routes, refresh rotation with reuse detection, the
  authenticator and confinement hooks, and a protected stub at the MCP endpoint path.
- OAuth, part one (A2a): `Agent Access Settings` (off by default), `Agent Access Client`, `Agent Access Grant`, `Agent Access Code`,
  the pinned list structure with administrator-added clients, redirect URI matching, the RFC 9728 and RFC 8414 metadata
  routes with their well-known redirects, and CORS for registered origins. Not usable yet.

## 0.0.1

- The skeleton: packaging, an empty hooks file, an empty list of known assistants, unit tests and CI. Not usable and not installed on any site.
