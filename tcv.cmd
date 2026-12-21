@echo off
rem THE CODE VERIFIER dalla riga di comando, senza finestra:  tcv commands
setlocal
set "PYTHONPATH=%~dp0src;%PYTHONPATH%"
set PYTHONUTF8=1
if defined TCV_PYTHON (set "PY=%TCV_PYTHON%") else (set "PY=python")
"%PY%" -m tcv.cli %*
exit /b %ERRORLEVEL%
