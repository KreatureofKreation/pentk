@echo off
REM start-pentk.bat — one-click launch on Windows.
REM
REM Opens a WSL window running `pentk serve`, then opens the GUI in your
REM default browser. Customize the env vars below if your setup differs.

REM ---- Customize here ------------------------------------------------------
if "%PENTK_WSL_DISTRO%"==""  set "PENTK_WSL_DISTRO=Ubuntu-24.04"
if "%PENTK_PROJECT_DIR%"=="" set "PENTK_PROJECT_DIR=~/projects/pentk"
if "%PENTK_BIND_HOST%"==""   set "PENTK_BIND_HOST=0.0.0.0"
if "%PENTK_BIND_PORT%"==""   set "PENTK_BIND_PORT=8000"
REM --------------------------------------------------------------------------

REM Sanity: WSL installed?
where wsl.exe >NUL 2>&1
if errorlevel 1 (
  echo wsl.exe not found on PATH. Install WSL with:
  echo     wsl --install -d %PENTK_WSL_DISTRO%
  echo Reboot, then re-run this script.
  pause
  exit /b 1
)

REM Sanity: chosen distro present?
wsl.exe --list --quiet | findstr /B /C:"%PENTK_WSL_DISTRO%" >NUL
if errorlevel 1 (
  echo WSL distro "%PENTK_WSL_DISTRO%" is not installed.
  echo Install with:  wsl --install -d %PENTK_WSL_DISTRO%
  echo Or set PENTK_WSL_DISTRO at the top of this script to whatever you have.
  pause
  exit /b 1
)

REM Launch the server in a new window so logs stay visible.
echo Starting pentk in %PENTK_WSL_DISTRO% at %PENTK_PROJECT_DIR% ...
start "pentk server (%PENTK_WSL_DISTRO%)" wsl.exe -d %PENTK_WSL_DISTRO% -- bash -lc ^
  "cd %PENTK_PROJECT_DIR% && source .venv/bin/activate && pentk doctor; pentk serve --host %PENTK_BIND_HOST% --port %PENTK_BIND_PORT%; echo; echo [pentk] server stopped. Press any key to close.; read -n 1"

REM Wait a few seconds for uvicorn to bind, then open the GUI.
timeout /t 4 /nobreak >NUL
start "" "http://127.0.0.1:%PENTK_BIND_PORT%"

exit /b 0
