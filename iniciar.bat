@echo off
cd /d "%~dp0"
if not exist .venv (
  echo Criando ambiente virtual...
  python -m venv .venv || goto :err
  .venv\Scripts\python -m pip install -q -r requirements.txt || goto :err
)
.venv\Scripts\python run.py
goto :eof
:err
echo Falha ao preparar o ambiente. Verifique se o Python 3.10+ esta instalado.
pause
