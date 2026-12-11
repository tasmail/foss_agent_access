# AGENTS.md

Rules for AI coding agents and humans working in this repository. The plan of the app is `docs/mcp/plan.md` in
`tasmail/erpnext-infra`; the rules of that repository's `AGENTS.md` apply here too.

## Scope and status

The app will make a Frappe v15 site a remote MCP server with its own OAuth authorization, so that users connect their own AI
assistants to their own account. Built: the skeleton (work package A1) and OAuth (A2: settings switch, tables, client registry, metadata routes, CORS,
authorize, consent, token, revoke, token confinement), the MCP endpoint with the read tools (A3), the user's pages (A5), the policy table and drafts (A4). The log and the limits (A6) are built too; what is left is the later work of the plan (release rows, docs, the freshness job). Nothing is installed on a site. Do not add a feature, a DocType or an endpoint
that the plan does not assign to the work package being done; scope changes need the owner's word and a plan change.

## How work is done

Every task, however small, goes through these steps:

1. **Analysis.** Read the code, the docs and the real state; write down what is known and what is not.
2. **Grilling.** Put every decision the analysis could not settle to the owner, with a recommended answer. If none is open, say "no open decisions".
3. **Plan**, in writing: scope, non-goals, files, side effects, risks, rollback, verification.
4. **Plan review** by an independent reviewer (a person or a fresh agent session with no shared context). The author reading their own plan is not a review.
5. **Implementation** on a branch, only after step 4.
6. **Pull request** with the plan and its review in the description. It is reviewed on its exact current head by an independent
   reviewer; the review is a PR comment naming the head SHA. A later commit needs a new review.
7. **Merge** only on the owner's command, only the reviewed head, after checking the PR state and CI.
8. **Deploy** (a build, installing the app on a site) only on the owner's explicit command, QA before production. The deploy tooling lives in `tasmail/erpnext-infra`.

Plan approval never authorises a side effect, a merge or a deploy. Nothing is pushed to `main`; check a PR with
`gh pr view <n> --json state,headRefName` before touching it, and never reuse a merged or closed branch.

## Rules

- **English everywhere** in the repository: code, comments, commits, PRs, docs, messages. No AI attribution, no `Co-Authored-By`,
  no session links, no model names.
- **Secrets never reach the console, a log, the model or a commit.** A script reads them internally and prints names, lengths or
  success. Tokens are never printed in tests or logs.
- **Never end with uncommitted changes**: commit and push on a branch, or ask.
- **Do not claim what is not true** in the README or any text: no claim beyond the code, no compatibility or security claims that are not tested.
- **No code from `Frappe_Assistant_Core`** (AGPL-3.0); it is not an MIT-compatible source. Code copied from any other project is
  named in the README with its licence.
- No `override_whitelisted_methods` (only the last override of a method wins, so apps collide).
- Customer texts say "AI assistant" («ШІ-помічник»); the technical names (`foss_agent_access`, the DocTypes `Agent Access *`, the
  scopes `agent.read` and `agent.draft`) stay admin-facing.
- Fail closed: any error in an authentication, confinement or policy check refuses the request.
- Our tokens are accepted only by `auth.authenticate` on the MCP endpoint path. A new route must never read a token of ours
  and `tests/test_surface.py` lists the allowed routes: adding one changes that list on purpose.

## Code conventions

- Frappe v15 only (`frappe>=15,<16` in `[tool.bench.frappe-dependencies]`, `dependencies = []` in `pyproject.toml`), flit, Python `>=3.10`.
  A Frappe upgrade is guarded by the version-pin test (`tests/test_skeleton.py`).
- **Tabs**, line length 110 (`ruff format`).
- Commit messages: one imperative English sentence without a prefix ("Add ...", "Fix ..."), one logical change per commit.
- Unit tests run without a bench; `tests/integration` runs in the bench job of CI (see the README) and is skipped without Frappe. Logic lives in modules that do not import Frappe at module level and take the database as a
  `store` argument (`tests/fakes.py` is the in-memory stand-in). The few files that must import Frappe (`api.py`, `mcp.py`,
  `store.py`, the DocType controllers) stay thin wrappers, are omitted from the coverage gate in `pyproject.toml`, and are
  exercised on a site. A decision goes into the tested modules, never into a wrapper.
- Format and lint locally before a push; CI runs `ruff check`, `ruff format --check` and `pytest --cov` (gate 90 percent) on the exact head.
