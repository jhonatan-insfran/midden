@echo off
REM ================================================================
REM  Recon Pasivo OSINT — Script de inicio para Windows
REM ================================================================
REM Uso:
REM   start.bat              -> modo desarrollo (backend + frontend Vite)
REM   start.bat --prod       -> modo produccion (sirve frontend compilado)
REM   start.bat --social     -> instala maigret + holehe (Social OSINT)
REM   start.bat --migrate    -> solo ejecuta la migracion de BD
REM ================================================================

setlocal EnableDelayedExpansion

set "SCRIPT_DIR=%~dp0"
set "VENV_DIR=%SCRIPT_DIR%venv"
set "FRONTEND_DIR=%SCRIPT_DIR%frontend"
set "PROD_MODE=false"
set "INSTALL_SOCIAL=false"
set "MIGRATE_ONLY=false"

REM Parsear argumentos
for %%A in (%*) do (
  if "%%A"=="--prod"    set "PROD_MODE=true"
  if "%%A"=="--social"  set "INSTALL_SOCIAL=true"
  if "%%A"=="--migrate" set "MIGRATE_ONLY=true"
  if "%%A"=="--help"    goto :HELP
  if "%%A"=="-h"        goto :HELP
)
goto :MAIN

:HELP
echo Uso: start.bat [--prod] [--social] [--migrate]
echo   --prod      Modo produccion (build frontend + sirve desde FastAPI)
echo   --social    Instala maigret + holehe para Modo Social OSINT
echo   --migrate   Solo ejecuta la migracion de base de datos
exit /b 0

:MAIN
echo.
echo ╔══════════════════════════════════════════╗
echo ║   Recon Pasivo OSINT — Inicio Windows   ║
echo ╚══════════════════════════════════════════╝
echo.

REM [1] Crear venv si no existe
if not exist "%VENV_DIR%\Scripts\activate.bat" (
  echo [1/4] Creando entorno virtual Python...
  python -m venv "%VENV_DIR%"
  if errorlevel 1 (
    echo [ERROR] No se pudo crear el venv. Verificar que Python 3.10+ esta instalado.
    pause
    exit /b 1
  )
)

REM [2] Instalar dependencias
echo [2/4] Instalando dependencias backend...
call "%VENV_DIR%\Scripts\pip.exe" install -q --upgrade pip
call "%VENV_DIR%\Scripts\pip.exe" install -q -r "%SCRIPT_DIR%requirements.txt"

REM Dependencias Social OSINT (opcional)
if "%INSTALL_SOCIAL%"=="true" (
  echo [2b] Instalando dependencias Social OSINT (maigret + holehe)...
  call "%VENV_DIR%\Scripts\pip.exe" install -q "maigret>=0.4.4" "holehe>=1.8"
  echo      OK: maigret y holehe instalados
)

REM [3] Migracion de BD
echo [3/4] Verificando migracion de base de datos...
call "%VENV_DIR%\Scripts\python.exe" "%SCRIPT_DIR%migrate_social_fields.py"

if "%MIGRATE_ONLY%"=="true" (
  echo Migracion completada.
  pause
  exit /b 0
)

REM Leer HOST y PORT del .env
set "HOST=127.0.0.1"
set "PORT=8000"
if exist "%SCRIPT_DIR%.env" (
  for /f "tokens=1,2 delims==" %%A in ('findstr /r "^HOST=" "%SCRIPT_DIR%.env"') do set "HOST=%%B"
  for /f "tokens=1,2 delims==" %%A in ('findstr /r "^PORT=" "%SCRIPT_DIR%.env"') do set "PORT=%%B"
)

REM [4a] Modo produccion
if "%PROD_MODE%"=="true" (
  echo [4/4] Compilando frontend React...
  cd /d "%FRONTEND_DIR%"
  call npm install --silent
  call npm run build
  cd /d "%SCRIPT_DIR%"
  echo.
  echo OK: Iniciando servidor en modo produccion...
  echo    ^> http://!HOST!:!PORT!
  echo.
  call "%VENV_DIR%\Scripts\uvicorn.exe" app.main:app --host !HOST! --port !PORT!
  goto :EOF
)

REM [4b] Modo desarrollo
echo [4/4] Iniciando servidores de desarrollo...
echo.
echo    Backend  ^> http://!HOST!:!PORT!
echo    Frontend ^> http://localhost:5173
echo.
echo    Cerrar esta ventana para detener el backend.
echo    El frontend se abre en otra ventana CMD.
echo.

REM Instalar node_modules si hace falta
if not exist "%FRONTEND_DIR%\node_modules" (
  echo    Instalando dependencias frontend (npm install)...
  cd /d "%FRONTEND_DIR%"
  call npm install --silent
  cd /d "%SCRIPT_DIR%"
)

REM Iniciar frontend en ventana separada
start "Recon OSINT - Frontend" cmd /k "cd /d "%FRONTEND_DIR%" && npm run dev"

REM Iniciar backend en esta ventana
call "%VENV_DIR%\Scripts\uvicorn.exe" app.main:app --host !HOST! --port !PORT! --reload

endlocal
