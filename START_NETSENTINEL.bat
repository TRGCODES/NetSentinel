@echo off
REM ==================================================================
REM  Starts the NetSentinel simulator + AI and opens the dashboard
REM  in your browser at http://localhost:5000
REM  Keep this black window open while you use the dashboard.
REM ==================================================================
cd /d "%~dp0"
where python >nul 2>nul && (set PY=python) || (set PY=py)
%PY% app.py
pause
