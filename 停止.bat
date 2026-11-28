@echo off
chcp 65001 >nul
title Stop Guardian Lock
cd /d "%~dp0"

echo Stopping port 3000...
set FOUND=0
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":3000" ^| findstr "LISTENING"') do (
  taskkill /F /PID %%a >nul 2>&1
  if %errorlevel% equ 0 (
    echo killed %%a
    set FOUND=1
  )
)
if %FOUND% equ 0 echo nothing on port 3000.
timeout /t 2 >nul