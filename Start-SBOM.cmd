@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
  ".venv\Scripts\python.exe" tools\build_web.py --serve
) else (
  python tools\build_web.py --serve
)
if errorlevel 1 pause
