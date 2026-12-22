@echo off
rem THE CODE VERIFIER from the command line, without a window:  tcv commands
setlocal
set "PYTHONPATH=%~dp0src;%PYTHONPATH%"
set PYTHONUTF8=1
set TCV_TERMINALE=1
if defined TCV_PYTHON (set "PY=%TCV_PYTHON%") else (set "PY=python")
"%PY%" -m tcv.cli %*
exit /b %ERRORLEVEL%
