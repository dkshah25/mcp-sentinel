# Platform Compatibility

- **Windows (verified):** Python 3.14.5, Node v24.16.0, npm 11.13.0. All CLI, gateway, SQLite, API, and frontend build checks pass. Three `os.symlink` tests skip when `WinError 1314` is raised without Developer Mode.
- **Linux / macOS:** Not directly executed in this Windows workspace; POSIX-compatible stdlib APIs are used throughout.
