@echo off
chcp 65001 >nul
title Stop Guardian Lock
cd /d "%~dp0"

:: ============================================================
::  加护锁 · 一键停止
::  精准杀掉占用 3000 端口的 Node 进程
::  不影响其他 Node 项目
:: ============================================================

echo.
echo  Stopping Guardian Lock (port 3000)...

set FOUND=0
for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":3000" ^| findstr "LISTENING"') do (
  taskkill /F /PID %%a >nul 2>&1
  if %errorlevel% equ 0 (
    echo  Killed process ID: %%a
    set FOUND=1
  )
)

if %FOUND% equ 0 (
  echo  No running service found on port 3000.
) else (
  echo.
  echo  Guardian Lock stopped.
)

echo.
timeout /t 2 >nul