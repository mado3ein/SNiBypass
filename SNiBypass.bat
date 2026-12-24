@echo off
setlocal EnableExtensions
chcp 65001 >nul
title SNiBypass ^| @DevMado3ein
cd /d "%~dp0"

rem ---------- elevate (WinDivert needs Administrator) ----------
net session >nul 2>&1
if errorlevel 1 (
    echo.
    echo   Requesting Administrator rights ^(UAC^)...
    if "%~1"=="" (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    ) else (
        powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -ArgumentList '%*' -Verb RunAs"
    )
    exit /b
)

set "PYTHONUTF8=1"
set "PYTHONIOENCODING=utf-8"

where python >nul 2>&1
if errorlevel 1 (
    echo   Python 3.10 or newer was not found in PATH.
    echo   Install it from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^)
    pause
    exit /b 1
)

python -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if errorlevel 1 (
    echo   Python 3.10 or newer is required.
    python --version
    pause
    exit /b 1
)

python -c "import pydivert" >nul 2>&1
if errorlevel 1 (
    echo   Installing dependency: pydivert ...
    python -m pip install --require-hashes -r "%~dp0requirements.txt"
    if errorlevel 1 (
        echo   pip install failed - check your internet connection.
        pause
        exit /b 1
    )
)

python "%~dp0run.py" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" if "%~1"=="" pause
exit /b %RC%
