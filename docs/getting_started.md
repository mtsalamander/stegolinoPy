# Getting Started — Step by Step for Absolute Beginners

Last updated: 2026-12-31

This guide walks you through everything from zero to your first scan. No
experience required — just follow the steps in order. For the deep dive (every
module, the byte-level analysis, the web app), see the
[tutorial](tutorial.md); for the web app, see [web.md](web.md).

> **Scan only networks you own or have permission to test.** The default
> settings already enforce this: stegolinopy refuses to scan public internet
> addresses until you explicitly allow it.

## Table of Contents

1. [Check your Python version](#1-check-your-python-version)
2. [Get the code](#2-get-the-code)
3. [Create a virtual environment](#3-create-a-virtual-environment)
4. [Install stegolinopy](#4-install-stegolinopy)
5. [Check that everything works](#5-check-that-everything-works)
6. [Run your first scan (CLI)](#6-run-your-first-scan-cli)
7. [Run the GUI](#7-run-the-gui)
8. [Run the web app](#8-run-the-web-app)
9. [If something goes wrong](#9-if-something-goes-wrong)

---

## 1. Check your Python version

stegolinopy needs **Python 3.10 or newer**. Open a terminal and run:

```bash
python3 --version
```

You should see something like `Python 3.12.x`. If it says 3.9 or older — or the
command is not found — install a recent Python first (from
[python.org](https://www.python.org/downloads/) or via your package manager).

## 2. Get the code

```bash
git clone https://github.com/mtsalamander/stegolinopy.git
cd stegolinopy
```

(Already have the folder? Just `cd` into it.)

## 3. Create a virtual environment

A *virtual environment* (`.venv`) is a self-contained Python for this project.
It keeps stegolinopy's packages separate from everything else on your system —
and it is the single most useful habit to build here.

```bash
python3 -m venv .venv
source .venv/bin/activate        # macOS / Linux
.venv\Scripts\activate          # Windows (Command Prompt)
```

After activation, your prompt usually shows `(.venv)` in front of it. **Every
command in this guide assumes the environment is activated** — if you skip this
step, commands may silently use the wrong Python (see
[step 9](#9-if-something-goes-wrong)).

To leave the environment later: `deactivate`.

## 4. Install stegolinopy

Pick **one** of these:

```bash
pip install -e ".[gui]"   # from the repo: modern CustomTkinter look — most people want this
pip install -e ".[dev]"   # everything needed to develop: GUI + tests + linters
pip install .              # plain install, no extras
```

- The `-e` ("editable") flag matters only if you plan to edit the source: your
  changes take effect immediately without reinstalling.
- The GUI needs the `gui` extra for its modern look; without it, it falls back
  to the classic tkinter styling and still works.
- The core scanner itself has **zero dependencies** — Python's standard library
  does all the networking.

After installing, these commands are available (while the venv is activated):
`stegolinopy`, `stegolinopy-gui`, `stegolinopy-flow`, `stegolinopy-analysis`,
`stegolinopy-web`.

## 5. Check that everything works

```bash
stegolinopy --self-test
```

This starts a local server on your own machine, scans it, and prints the
findings — no network access needed. A healthy run looks like:

```text
Self-test OK: 4 findings against local server
  [info] banner: banner: STEGOLINOPY-SELFTEST 1.0
  ...
```

If that line appears, you are done with setup. 🎉

## 6. Run your first scan (CLI)

Scan the common ports on your own machine — the safest possible first scan:

```bash
stegolinopy 127.0.0.1 -p 22 80 443
```

Then try your home network (replace `192.168.1.0` with your actual subnet —
`192.168.0.0/24` or `10.0.0.0/24` are the usual ones):

```bash
stegolinopy 192.168.1.0/24 -p 1-1024
```

Three range shapes are accepted in the same field: a single IP
(`192.168.1.5`), a start-end range (`192.168.1.1-192.168.1.254`), or a CIDR
network (`192.168.1.0/24`).

By default, scanning **public** internet addresses is blocked (exit code 2 with
a clear message). That is a deliberate safety guard, not a bug — see the
[README](../README.md#scan-restriction-policy) for the `--scan-range` override.

## 7. Run the GUI

```bash
stegolinopy-gui
```

(or `python -m stegolinopy.gui` — both are equivalent once the package is
installed in the activated environment.)

The main window has seven tabs — 📡 Scan / 🔬 Analysis / 🌐 Devices / 🛡 CVE /
🌊 Flow / 🕘 History / 🧰 Tools; the Scan tab is where you enter the target
range, pick modules via checkboxes, and press **Start Scan**. Double-click a
findings row to inspect its captured bytes, and press the **?**/help pane to
learn what each module does. The [tutorial](tutorial.md) walks through every
window.

## 8. Run the web app

The web app is a FastAPI backend + React frontend:

```bash
pip install ".[web]"
stegolinopy-web --host 127.0.0.1 --port 8000
```

Then open <http://127.0.0.1:8000> in your browser. Details in
[docs/web.md](web.md).

## 9. If something goes wrong

| Symptom | Cause & fix |
|---|---|
| `ModuleNotFoundError: No module named 'stegolinopy'` | You ran the file directly (`python src/stegolinopy/gui.py`) or used the wrong interpreter. Put the file's *parent's parent* on the path — in practice: activate the venv and use `stegolinopy-gui` or `python -m stegolinopy.gui`, never a direct script path. |
| `python: command not found` (or wrong version) | The venv is not activated. Run `source .venv/bin/activate` (macOS/Linux) or `.venv\Scripts\activate` (Windows) from the project root. |
| `ModuleNotFoundError: No module named 'tkinter'` (Linux) | The GUI needs Tk, which some minimal Python installs omit. Install your distro's Tk package (e.g. `apt install python3-tk`). The CLI works without it. |
| Scan reports `Blocked by scan restriction policy` | Working as intended: default mode only allows private/reserved ranges. Use `--scan-range any` if you really intend to scan a public address (and have authorization). |
| `stegolinopy: command not found` after `pip install` | The venv's `bin` directory is not on your `PATH` — activate the venv, or call `python -m stegolinopy` instead. |
| Nothing found on a scan | Silence is normal: host-scoped modules skip targets given with an explicit port, and port-scoped modules only run against `host:port`. See the [tutorial](tutorial.md) for module scope. |

---

Next: the [tutorial](tutorial.md) covers every module, the protocol dataflow
animation, the byte-level analysis pane, and the Python API.