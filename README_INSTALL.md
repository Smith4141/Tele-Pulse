# Tele-Pulse installation helper files

These helper files are intended to be copied into the **root** of the existing
`Smith4141/Tele-Pulse` repository. They do not replace the application's source
code or modify its existing `package.json` / `requirements.txt`.

## Windows

1. Install Node.js LTS: https://nodejs.org/
2. Install Python 3 from https://www.python.org/downloads/windows/ and enable
   **Add Python to PATH** and the Python Launcher.
3. Copy these files/folders into the repository root.
4. Run `install_windows.bat`.
5. Run `start_windows.bat`.

The Windows launcher adds `tools/` to PATH. Its `python3.cmd` shim forwards
`python3` calls to `py -3`, which can help a Node child process that explicitly
tries to spawn `python3` on Windows.

## Linux / Ubuntu VPS

1. Install Node.js LTS and npm.
2. Copy these files into the repository root.
3. Run `chmod +x install_linux.sh && ./install_linux.sh`.
4. Run `npm run start`.

The Linux installer installs Python 3, a virtual environment and the packages
listed in the repository's existing `requirements.txt`.

## Important

- The repository currently lists `telethon>=1.46.0` in `requirements.txt`.
- The repository README describes a Telegram Bot opt-in broadcast flow.
  The screenshot supplied separately shows a Telethon phone-OTP/session workflow.
  These may be different parts/builds of the application. These helper files
  install the dependencies but cannot guarantee that every screenshot feature
  is present or repair a missing/incorrect Python spawn call in source code.
- If the application still reports `spawn python3 ENOENT`, start it using
  `start_windows.bat` (not by double-clicking another launcher). If it persists,
  the actual source code that launches the Telethon worker must be inspected
  and adjusted to use a platform-aware Python executable.
- Do not commit `.env`, API hashes, bot tokens, phone OTPs, session files,
  or other credentials to a public repository. Keep them in local environment
  variables or a private secrets store.
- Broadcast only to users who explicitly opted in, and respect Telegram limits
  and unsubscribe requests.
