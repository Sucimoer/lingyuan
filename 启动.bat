@echo off
chcp 65001 >nul
title Guardian Lock - Running
cd /d "%~dp0"

:: ============================================================
::  加护锁 · 一键启动
::  双击运行。关闭此窗口即停止服务。
:: ============================================================

:: 检查 Node.js 是否安装
where node >nul 2>&1
if %errorlevel% neq 0 (
  echo.
  echo  ============================================
  echo   [ERROR] Node.js not found
  echo.
  echo   Please install Node.js from:
  echo   https://nodejs.org
  echo.
  echo   After install, double-click this file again.
  echo  ============================================
  echo.
  pause
  exit /b 1
)

:: 检查端口 3000 是否被占用
netstat -ano | findstr ":3000" | findstr "LISTENING" >nul
if %errorlevel% equ 0 (
  echo.
  echo  ============================================
  echo   [ERROR] Port 3000 is already in use
  echo.
  echo   Maybe Guardian Lock is already running.
  echo   Run "stop.bat" to stop it first.
  echo  ============================================
  echo.
  pause
  exit /b 1
)

echo.
echo  ============================================
echo   Guardian Lock - Starting...
echo.
echo   Admin panel: http://localhost:3000/guardian
echo.
echo   Browser will open in 3 seconds
echo.
echo   DO NOT CLOSE THIS WINDOW
echo   Close this window = stop service
echo  ============================================
echo.

:: 延迟 3 秒后打开浏览器（等 Node 完成启动）
start "" cmd /c "timeout /t 3 /nobreak >nul && start http://localhost:3000/guardian"

:: 启动 Node（前台运行，保持窗口）
node server.js

echo.
echo   Service stopped
pause