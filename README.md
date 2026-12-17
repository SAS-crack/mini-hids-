# Mini-HIDS

Mini-HIDS is a portable, rule-based educational Windows monitoring prototype. It demonstrates process visibility, file integrity events, simple rules, SQLite persistence, and a Streamlit dashboard. It is not advanced intrusion detection, an antivirus, or a replacement for Windows Task Manager/Security tools.

## Requirements
Windows 10/11 and Python 3.10 or newer (64-bit recommended).

## Setup and use
1. Extract the ZIP to a writable folder.
2. Run `setup.bat` once. It creates a local virtual environment and installs dependencies.
3. Run `run.bat` and open the local Streamlit URL, usually `http://localhost:8501`.
4. Enter a folder you own in the dashboard, create a baseline, start file monitoring, and scan processes.

The database and baseline are stored under `data/`. The project uses relative paths and can be moved to another Windows PC, then set up there.

## Features
- `psutil` process snapshots: PID, name, user, CPU, memory, status, executable path. PID 0 is excluded and CPU is measured across two samples.
- `watchdog` create/modify/delete events plus SHA-256 baseline comparison for a selected folder.
- SHA-256 baseline generation for files within the configured size limit.
- Transparent educational rules for script-capable processes and high CPU usage.
- SQLite event/process history and a Streamlit dashboard.

Use **Check file integrity** after creating a baseline to detect created, modified, and deleted files. Detected changes are written to the alert/event table with source `baseline`.

## Configuration
Edit `config.json` before starting. Leave `monitor_folder` empty to choose it in the UI. Paths are resolved relative to the project directory.

## Troubleshooting
- If setup fails, install Python from python.org with the launcher/PATH option and run setup again.
- Some process details require permissions and may be unavailable; this is expected.
- For a clean restart, stop the dashboard and remove only `data/mini_hids.db` and `data/baseline.json`.

## Testing
After setup, run `python self_test.py`; with pytest installed, run `python -m pytest -q`.

