@echo off
title NetScope — Network Intelligence & Diagnostics
cd /d "%~dp0"
echo Starting NetScope on http://127.0.0.1:8765 ...
"%~dp0backend\.venv\Scripts\python.exe" "%~dp0start_netscope.py"
pause
