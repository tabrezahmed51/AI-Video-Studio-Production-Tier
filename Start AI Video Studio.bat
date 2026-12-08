@echo off
setlocal
chcp 65001 >nul
title AI Video Studio - Production Tier
cd /d "%~dp0"

set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"
set "PYTHONUNBUFFERED=1"
set "PORT=7860"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found: .venv
    echo Recreate it with: py -3.11 -m venv .venv
    pause
    exit /b 1
)

rem If the studio is already running, just open the dashboard.
netstat -ano | findstr ":7860" | findstr "LISTENING" >nul 2>&1
if not errorlevel 1 (
    start "" "http://127.0.0.1:7860"
    exit /b 0
)

rem Open the dashboard automatically once the server is up.
start "" /b powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "%~dp0scripts\open-browser.ps1"

echo ============================================================
echo   AI Video Studio (Production Tier)
echo   Dashboard: http://127.0.0.1:7860
echo   Close this window or press Ctrl+C to stop the server.
echo ============================================================
echo.

".venv\Scripts\python.exe" main.py

echo.
echo Server stopped.
pause
