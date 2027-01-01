@echo off
chcp 65001 >nul
title SNiBypass - install
cd /d "%~dp0"
echo Installing SNiBypass dependencies...
python -m pip install --require-hashes -r requirements.txt
if errorlevel 1 (
    echo.
    echo pip install failed. Make sure Python 3.10+ is installed and in PATH.
) else (
    echo.
    echo Done. Run SNiBypass.bat to open the CMD UI.
)
pause
