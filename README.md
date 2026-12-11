# foss_agent_access

AI Assistant Access («Доступ для ШІ-помічників»): a planned Frappe v15 app that lets users connect their own AI assistants to
their own ERPNext account.

Status: **skeleton, not usable.** The repository holds the packaging, the hooks file (no hook is active), an empty list of known
assistants, the CI and the rules for contributors. Nothing is released, nothing is installed on any site, and the app does nothing
yet. There are no DocTypes, no endpoints and no OAuth code.

The plan, the decisions and the work packages are in `docs/mcp/plan.md` of the infrastructure repository `tasmail/erpnext-infra`.
The skeleton is work package A1; everything else in the plan is not built.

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
