@echo off
rem THE CODE VERIFIER's tests on Linux, on the PC: with WSL if present, otherwise with Docker.
rem The project is copied to a temporary Linux folder (without .venv and .git): nothing is written here.
rem Usage: scripts\collaudo-linux.cmd [pytest arguments]
setlocal
set "QUI=%~dp0.."
set "ARGOMENTI=%*"
if "%ARGOMENTI%"=="" set "ARGOMENTI=-q"

wsl.exe -l -q >nul 2>nul
if not errorlevel 1 goto con_wsl
where docker >nul 2>nul
if not errorlevel 1 goto con_docker
echo Neither WSL nor Docker on this PC.
echo For WSL (needs the administrator and then a reboot):  wsl --install -d Ubuntu
echo For Docker: Docker Desktop from https://www.docker.com/products/docker-desktop/
exit /b 2

:con_wsl
echo Tests in WSL...
wsl.exe -e bash -lc "set -e; src=\"$(wslpath '%QUI%')\"; dst=$(mktemp -d); tar -C \"$src\" --exclude=.venv --exclude=.git --exclude=tcv-report -cf - . | tar -C \"$dst\" -xf -; cd \"$dst\"; python3 -m venv .venv; .venv/bin/pip install -q -e '.[dev,scanners]'; rc=0; .venv/bin/python -m pytest %ARGOMENTI% || rc=$?; rm -rf \"$dst\"; exit $rc"
exit /b %errorlevel%

:con_docker
echo Tests in Docker (python:3.12-slim)...
docker run --rm -v "%QUI%:/src:ro" python:3.12-slim bash -c "set -e; mkdir /work; tar -C /src --exclude=.venv --exclude=.git --exclude=tcv-report -cf - . | tar -C /work -xf -; cd /work; apt-get update -qq >/dev/null; apt-get install -y -qq git >/dev/null; pip install -q -e '.[dev,scanners]'; python -m pytest %ARGOMENTI%"
exit /b %errorlevel%
