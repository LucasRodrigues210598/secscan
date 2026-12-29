@echo off
rem SecScan - abre o app em janela propria (sem terminal na tela)
setlocal
set "ROOT=%~dp0"
if exist "%ROOT%backend\venv\Scripts\pythonw.exe" (
  start "" "%ROOT%backend\venv\Scripts\pythonw.exe" "%ROOT%launcher.py"
) else (
  start "" pythonw "%ROOT%launcher.py"
)
endlocal
