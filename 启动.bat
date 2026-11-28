@echo off
chcp 65001 >nul
title Guardian Lock
cd /d "%~dp0"

where node >nul 2>&1
if %errorlevel% neq 0 (
  echo Node.js not found. Install from https://nodejs.org
  pause
  exit /b 1
)

netstat -ano | findstr ":3000" | findstr "LISTENING" >nul
if %errorlevel% equ 0 (
  echo Port 3000 already in use. Run stop.bat first.
  pause
  exit /b 1
)

echo Starting...
echo Admin: http://localhost:3000/guardian
echo Close this window to stop.

start "" cmd /c "timeout /t 3 /nobreak >nul && start http://localhost:3000/guardian"
node server.js

echo stopped
pause