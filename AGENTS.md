# AGENTS.md — stegolinopy

Context for AI coding agents working in this repository.

## What this is

`stegolinopy` is a modular network scanner in Python: a stdlib-only core engine with
optional extras for the GUI and web app. It is a **personal, professional-grade
project** — treat every line as if it were shipping.

**Authorization scope:** use it only on networks you own or are authorized to test.
Never suggest or implement anything that enables unauthorized scanning.

## Layout

```
src/stegolinopy/          # package (src layout)
  core/ engine/ modules/  # Tk-free scan engine — shared by CLI, GUI, web
  cli.py gui*.py          # CLI + tkinter GUI entry points
  web/                    # FastAPI backend + committed built assets (static/)
  i18n.py translations_*  # EN/DE/FR translation tables
tests/                    # pytest suite
web/                      # frontend SOURCE (Vite + React 19 + TS strict + Tailwind v4)
  index.html src/ ...
docs/                     # README is at root; tutorial.md, getting_started.md, web.md,
                          #   example_usage.md, img/, make_images.py
scripts/                  # build_pyz.py, capture_tutorial_screenshots.py
```

Naming note: repo-root `web/` = frontend source; `src/stegolinopy/web/` = backend
package. Built assets are committed into the Python package so `pip install
"stegolinopy[web]"` needs no Node.

## Commands

```bash
# tests (dev extra installs everything)
.venv/bin/python -m pytest tests/            # full suite
.venv/bin/python -m pytest tests/test_cli.py # single file

# lint / types / security / dead code
.venv/bin/ruff check src tests
.venv/bin/mypy
.venv/bin/bandit --quiet --recursive src/
.venv/bin/vulture src/stegolinopy

# all of the above at once (hooks: ruff, mypy, bandit, vulture)
.venv/bin/pre-commit run --all-files

# frontend
cd web && npm run dev    # dev server
cd web && npm run build  # production build → committed to src/stegolinopy/web/static/

# web app run
.venv/bin/python -m stegolinopy.web --host 127.0.0.1 --port 8000   # see docs/web.md
```

Python ≥ 3.10. Runtime dependency count is intentionally zero — the core stays
stdlib-only; anything new goes behind an extra (`gui`, `web`, `dev`).

## Conventions

- **No mocks, stubs, or placeholders.** Everything committed is fully implemented.
- Zero runtime deps in the core; new deps only via optional extras.
- Ruff line length 120; mypy strict enough to be clean; keep all four pre-commit
  checks green before considering work done.
- UI text goes through the i18n tables (EN/DE/FR); engine errors carry machine
  keys (`key` + `params`) rather than pre-formatted strings.
- The tkinter GUI and the web backend both sit on the same Tk-free engine —
  don't fork engine behavior per frontend; keep the shared path intact.
- Docs are a deliverable: README/CHANGELOG/docs are updated alongside code;
  key counts and feature lists in docs must stay in sync (they are asserted in
  tests/CI style — verify before editing).

## Working with this repo

- The user edits this repo **live, in parallel**. Never commit, stage, or
  reformat files that aren't yours — check `git status` first and ask before
  touching anything that looks like work in progress.
- Prefer small, reviewable commits with conventional messages
  (`feat:`, `fix:`, `docs:`).
- Run the full check suite (pytest + ruff + mypy + bandit + vulture) before
  declaring anything complete.

## Persona skills

User-level persona skills (`~/.qwen/skills/`, routed via `~/.qwen/AGENTS.md`)
apply here as well. Project-specific emphasis:

- `/security-review` — the scan engine, web backend (FastAPI/WebSocket), and
  restriction/policy logic are security-critical; review them before commits
  that touch input parsing, job lifecycle, or network handling.
- `/gui-ux-expert` — both UIs: the tkinter GUI and the `web/` React SPA.
- `/documentation-expert` — README, docs/tutorial.md, docs/web.md must stay
  in sync with the code (key/feature counts included).
- `/software-tester` — the pytest suite; new engine or web behavior ships
  with tests.
- `/software-developer` and `/software-architect` — default personas for
  implementation and engine-structure work (the Tk-free shared engine path).