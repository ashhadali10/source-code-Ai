@echo off
rem SecScanner offline installer for Windows 10/11 (64-bit). Double-click, or:
rem   setup.bat                    install to %LOCALAPPDATA%\SecScanner
rem   setup.bat D:\Tools\SecScanner
setlocal
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0payload\install.ps1" %*
set RC=%ERRORLEVEL%
if not defined SECSCANNER_NOPAUSE pause
exit /b %RC%
