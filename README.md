# MonClub Access and TV for Windows

This repository builds two desktop applications. Access connects a gym's ZKTeco devices to MonClub and gives staff a local interface for enrollment, member lookup, entry history, synchronization and device status. TV binds host monitors to screens and plays locally cached content. Each application runs a Python process and uses a Tauri 2 desktop shell with a React interface.

| Application | Start from the repository root | Default local API | Storage under the data root |
| --- | --- | --- | --- |
| Access | `run_access_app.bat` or `python -m access.main` | `127.0.0.1:8788` | `access/access.db`, `access/config.json` |
| TV | `run_tv_app.bat` or `python -m tv.main` | `127.0.0.1:8789` | `tv/tv.db`, `tv/config.json` |

`run_app.bat` also starts Access. The Windows data root defaults to `%PROGRAMDATA%\MonClub Access`, with a fallback under `%LOCALAPPDATA%`. Set `MONCLUB_ACCESS_DATA_ROOT` before starting Python to select a separate development or test directory. See [storage paths](app/core/utils.py) and [component defaults](shared/component_identity.py).

## Development setup

The release script requires Python 3.14. Access requires a 32-bit interpreter for its native SDKs. TV packaging uses Python 3.14 and has no 32-bit requirement. To prepare the Access development environment in PowerShell, run these commands at the repository root.

```powershell
py -3.14-32 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
Set-Location tauri-ui
npm ci
Set-Location ..
```

For a source checkout that needs a built desktop shell, run `.\build_tauri_shell.ps1 -Component access` or `-Component tv`. This step uses the Rust/Tauri and Windows native build toolchain. The Vite frontend can also be started from `tauri-ui` with `npm run dev`.

## Local checks

From the repository root, the following PowerShell commands run the application tests with a disposable data directory, check SQL parameter counts, and verify the frontend.

```powershell
$env:MONCLUB_ACCESS_DATA_ROOT = Join-Path $env:TEMP ("monclub-test-" + [guid]::NewGuid())
.\.venv\Scripts\python.exe -m pytest tests/ -q --ignore=tests/_pydeps --ignore-glob='**/pytest_tmp_*' --ignore-glob='**/.tmp_pytest*' -p no:cacheprovider
.\.venv\Scripts\python.exe tools/check_sql_arity.py
Set-Location tauri-ui
npm test
npm run typecheck
```

## Where to read next

- [Architecture and source map](project_description.md) locates the Python runtimes, HTTP handlers, desktop UI and packaging.
- [Access developer guide](guide_for_agents_and_dev.md) documents DEVICE, AGENT and ULTRA modes, protocol routing, offline behavior, device ownership, and the software updater. It identifies behavior confirmed in tests and on hardware.
- [PullSDK guide](pullsdk_guide.md) covers controller tables and the panel driver. [zkemkeeper guide](zkemkeeper_guide.md) covers the COM driver for standalone terminals. ZK9500 enrollment uses the separate [ZKFinger wrapper](app/sdk/zkfinger.py).
- [Watchdog documentation](packaging/watchdog/README.md) covers the Windows Access watchdog.
