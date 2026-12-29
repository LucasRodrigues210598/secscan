@echo off
rem SecScan - para o servidor local iniciado pelo atalho
setlocal
set "ROOT=%~dp0"
set "PORT=%SECSCAN_PORT%"
if "%PORT%"=="" set "PORT=8710"

rem mata quem estiver escutando na porta: essa e a fonte da verdade
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-NetTCPConnection -LocalPort %PORT% -State Listen -ErrorAction SilentlyContinue | Select-Object -ExpandProperty OwningProcess -Unique | ForEach-Object { Stop-Process -Id $_ -Force -ErrorAction SilentlyContinue }" >nul 2>&1

rem se sobrou um pid escrito, limpa tambem
if not exist "%ROOT%server.pid" goto fim
set /p PID=<"%ROOT%server.pid"
taskkill /F /PID %PID% >nul 2>&1
del "%ROOT%server.pid" >nul 2>&1
:fim
echo Servidor local do SecScan parado.
pause
