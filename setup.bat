@echo off
REM ==================================================================
REM  NetSentinel - one-time setup: installs the Python libraries.
REM  Double-click once. Needs Python 3.10 or newer.
REM ==================================================================
cd /d "%~dp0"
where python >nul 2>nul && (set PY=python) || (set PY=py)
%PY% -m pip install --upgrade pip
%PY% -m pip install -r requirements.txt
echo.
echo Setup finished. Now double-click START_NETSENTINEL.bat
pause
