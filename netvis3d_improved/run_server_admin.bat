@echo off
cd /d "%~dp0"
setlocal enabledelayedexpansion

REM Request admin privileges if not already running as admin
net session >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo Requesting administrator privileges...
    powershell -Command "Start-Process cmd -ArgumentList '/c %~s0' -Verb RunAs"
    exit /b
)

REM Now running as admin
echo Running API Server with Administrator privileges...
.venv\Scripts\uvicorn.exe bridge.api_server:app --host 127.0.0.1 --port 8000 --reload
pause
