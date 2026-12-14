@echo off
cd /d "%~dp0"
title CyberPort Scanner Enterprise

echo ================================================================
echo   CyberPort Scanner Enterprise
echo ================================================================
echo.
echo [*] Starting CyberPort Scanner...
echo.

python app.py

if errorlevel 1 (
    echo.
    echo [!] An error occurred while running the application.
    pause
)
