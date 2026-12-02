@echo off
setlocal
cd /d "%~dp0"
if not exist "node_modules" (
  echo Dependencies not installed. Run install_windows.bat first.
  exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing. Run install_windows.bat first.
  exit /b 1
)
set "PATH=%CD%\tools;%CD%\.venv\Scripts;%PATH%"
call npm run start
