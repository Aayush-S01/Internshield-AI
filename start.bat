@echo off
cd /d "%~dp0"
title InternShield AI Server
echo =======================================================
echo   Starting InternShield AI Server...
echo =======================================================

:: Locate Node.js
set NODE_EXE=node
where node >nul 2>nul
if %errorlevel% neq 0 (
  if exist "C:\Program Files\nodejs\node.exe" (
    set "NODE_EXE=C:\Program Files\nodejs\node.exe"
  ) else (
    echo [ERROR] Node.js executable not found in PATH or standard location.
    pause
    exit /b 1
  )
)

:: Launch browser in background after 1 second
start "" powershell -NoProfile -Command "Start-Sleep -Seconds 1; Start-Process 'http://localhost:3000'"

echo Access URL: http://localhost:3000
echo Press Ctrl+C in this window to stop the server.
echo =======================================================
"%NODE_EXE%" server.js
pause
