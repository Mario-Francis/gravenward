# AGENTS.md

Instructions for coding agents working in this repository. The text below is copied unchanged from section 1 of `docs/build-plan.md`. The source of truth for what to build is `docs/requirements.md`.

## 1. Rules for the agent

1. Build only what the requirements mark "Must" or "Should". Items marked (v1.1), including POL-11 and DEP-7, stay out, and so do the features listed in section 3.2. Exception: the refusal behaviors section 3.2 requires must still be built (in T08): WebSocket and other HTTP upgrade requests get 400 `upgrade_not_supported`, and a CORS preflight (OPTIONS) without a token gets 401.
2. Write all code from scratch. Never use code, data, credentials, designs or internal knowledge from any employer, current or past. Use only open-source dependencies with MIT, Apache 2.0 or BSD licenses.
3. A task is done only when its listed tests exist and pass, `dotnet build` has zero warnings, and `CHANGELOG.md` is updated.
4. Never invent numbers. NFR-1, NFR-3 and NFR-4 results go in `docs/performance.md` only after they are measured, with the method and hardware.
5. Never log tokens, bodies, query string values, cookies or passwords (IDN-8, AUD-11).
6. If a requirement is unclear, or two requirements conflict, stop and ask. Do not guess.
7. Small commits with Conventional Commit messages.
8. Copy this section into `AGENTS.md` at the repo root.
