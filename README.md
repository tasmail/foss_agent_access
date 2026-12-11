# foss_agent_access

AI Assistant Access («Доступ для ШІ-помічників»): a planned Frappe v15 app that lets users connect their own AI assistants to
their own ERPNext account.

Status: **not usable yet, nothing is installed on any site.** Built so far: the skeleton (packaging, CI, rules for
contributors), and the first half of the OAuth layer (work package A2a): the settings switch (off by default), the tables for
clients, grants and codes, the registry of known assistants (an empty pinned list) and of clients an administrator adds, the
OAuth metadata documents (RFC 9728, RFC 8414) with their well-known paths, and CORS for registered browser origins. Not
built: the authorization, consent and token endpoints, token confinement, the MCP endpoint, the tools, the policy, the
consent and "Connected assistants" pages and the log.

The plan, the decisions and the work packages are in `docs/mcp/plan.md` of the infrastructure repository `tasmail/erpnext-infra`.
The skeleton is work package A1; everything else in the plan is not built.

Do not install or release this state alone: the metadata documents already advertise the authorization, token and revoke routes,
which arrive with the next work package.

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

The rules for contributors are in `AGENTS.md`.
