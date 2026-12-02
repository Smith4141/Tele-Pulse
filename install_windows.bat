@echo off
setlocal
cd /d "%~dp0"

echo === Tele-Pulse Windows setup ===
where node >nul 2>nul
if errorlevel 1 (
  echo ERROR: Node.js is missing. Install the current LTS release from https://nodejs.org/
  exit /b 1
)
where npm >nul 2>nul
if errorlevel 1 (
  echo ERROR: npm is missing. Reinstall Node.js LTS.
  exit /b 1
)

where py >nul 2>nul
if errorlevel 1 (
  echo ERROR: Python Launcher is missing. Install Python 3 from https://www.python.org/downloads/windows/
  echo During setup, enable "Add Python to PATH" and install the Python Launcher.
  exit /b 1
)

py -3 --version
if errorlevel 1 (
  echo ERROR: Python 3 could not be started.
  exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  py -3 -m venv .venv
  if errorlevel 1 exit /b 1
)

".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 exit /b 1

if exist "requirements.txt" (
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt
  if errorlevel 1 exit /b 1
)

if not exist "tools" mkdir tools
(
  echo @echo off
  echo py -3 %%*
) > "tools\python3.cmd"

call npm install
if errorlevel 1 exit /b 1

if not exist ".env" if exist ".env.example" copy ".env.example" ".env" >nul

echo.
echo Setup complete.
echo Run start_windows.bat to launch the application.
