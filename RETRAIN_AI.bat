@echo off
REM ==================================================================
REM  (Optional) Rebuild everything from scratch - about 12 minutes:
REM   1. record labelled traffic from the simulator
REM   2. train the AI (NSL-KDD + simulator)
REM   3. evaluate on the test sets and redraw all graphs
REM   4. run the AI-off vs AI-on experiments
REM ==================================================================
cd /d "%~dp0"
where python >nul 2>nul && (set PY=python) || (set PY=py)
%PY% ai\build_dataset.py
%PY% ai\train.py
%PY% ai\evaluate.py
%PY% tests\run_experiments.py
echo Done. Results are in the results folder.
pause
