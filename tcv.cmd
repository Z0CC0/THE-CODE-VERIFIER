@echo off
rem THE CODE VERIFIER from the command line, without a window:  tcv commands
setlocal
rem Programs are never looked up in the current folder (often the project being checked), here and in
rem every program tcv starts: a python.bat or git.exe of the project must not run.
set NoDefaultCurrentDirectoryInExePath=1
if defined PYTHONPATH (set "PYTHONPATH=%~dp0src;%PYTHONPATH%") else (set "PYTHONPATH=%~dp0src")
set PYTHONUTF8=1
set TCV_TERMINALE=1
rem Same order as the window: the .venv next to this file, then TCV_PYTHON, then python.
if exist "%~dp0.venv\Scripts\python.exe" (
  set "PY=%~dp0.venv\Scripts\python.exe"
) else if defined TCV_PYTHON (
  set "PY=%TCV_PYTHON%"
) else (
  set "PY=python"
)
"%PY%" -I -S -c "import sys; sys.exit(0 if sys.version_info[:2] >= (3, 11) else 3)" >nul 2>&1
if errorlevel 1 goto senza_python
rem -P: the current folder does not go into sys.path (a json.py of the project would be imported instead of json).
"%PY%" -P -m tcv.cli %*
exit /b %ERRORLEVEL%

:senza_python
echo tcv: serve Python 3.11 o piu' ("%PY%" manca o e' troppo vecchio): https://www.python.org/downloads/ oppure TCV_PYTHON=percorso\python.exe 1>&2
echo tcv: needs Python 3.11 or newer ("%PY%" is missing or too old): https://www.python.org/downloads/ or TCV_PYTHON=path\python.exe 1>&2
exit /b 9009
