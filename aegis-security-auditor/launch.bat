@echo off
py -3.9 "%~dp0passaudit.py"
if errorlevel 1 (
  echo Failed to launch with py -3.9. Trying default python...
  python "%~dp0passaudit.py"
  pause
)
