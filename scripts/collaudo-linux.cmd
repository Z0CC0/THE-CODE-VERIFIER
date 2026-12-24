@echo off
rem Collaudi di THE CODE VERIFIER su Linux, sul PC: con WSL se c'e', se no con Docker.
rem Il progetto si copia in una cartella provvisoria di Linux (senza .venv e .git): niente viene scritto qui.
rem Uso: scripts\collaudo-linux.cmd [argomenti di pytest]
setlocal
set "QUI=%~dp0.."
set "ARGOMENTI=%*"
if "%ARGOMENTI%"=="" set "ARGOMENTI=-q"

wsl.exe -l -q >nul 2>nul
if not errorlevel 1 goto con_wsl
where docker >nul 2>nul
if not errorlevel 1 goto con_docker
echo Ne' WSL ne' Docker su questo PC.
echo Per WSL (serve l'amministratore e poi un riavvio):  wsl --install -d Ubuntu
echo Per Docker: Docker Desktop da https://www.docker.com/products/docker-desktop/
exit /b 2

:con_wsl
echo Collaudi in WSL...
wsl.exe -e bash -lc "set -e; src=\"$(wslpath '%QUI%')\"; dst=$(mktemp -d); tar -C \"$src\" --exclude=.venv --exclude=.git --exclude=tcv-report -cf - . | tar -C \"$dst\" -xf -; cd \"$dst\"; python3 -m venv .venv; .venv/bin/pip install -q -e '.[dev,scanners]'; rc=0; .venv/bin/python -m pytest %ARGOMENTI% || rc=$?; rm -rf \"$dst\"; exit $rc"
exit /b %errorlevel%

:con_docker
echo Collaudi in Docker (python:3.12-slim)...
docker run --rm -v "%QUI%:/src:ro" python:3.12-slim bash -c "set -e; mkdir /work; tar -C /src --exclude=.venv --exclude=.git --exclude=tcv-report -cf - . | tar -C /work -xf -; cd /work; apt-get update -qq >/dev/null; apt-get install -y -qq git >/dev/null; pip install -q -e '.[dev,scanners]'; python -m pytest %ARGOMENTI%"
exit /b %errorlevel%
