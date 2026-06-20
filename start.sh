#!/usr/bin/env bash
# ============================================================
# Recon Pasivo OSINT — Script de inicio para Linux / Qubes OS
# ============================================================
# Uso:
#   bash start.sh           — modo desarrollo (backend + frontend Vite)
#   bash start.sh --prod    — modo produccion (solo backend, sirve frontend compilado)
#   bash start.sh --social  — instala dependencias de Social OSINT (maigret + holehe)
#   bash start.sh --help    — muestra esta ayuda
# ============================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="$SCRIPT_DIR/venv"
FRONTEND_DIR="$SCRIPT_DIR/frontend"
PROD_MODE=false
INSTALL_SOCIAL=false

# --- Parsear argumentos ---
for arg in "$@"; do
  case $arg in
    --prod)    PROD_MODE=true ;;
    --social)  INSTALL_SOCIAL=true ;;
    --help|-h)
      echo "Uso: bash start.sh [--prod] [--social]"
      echo "  --prod    Modo produccion (build frontend + sirve desde FastAPI)"
      echo "  --social  Instala maigret + holehe para Modo Social OSINT"
      exit 0
      ;;
  esac
done

echo ""
echo "======================================================"
echo "    Recon Pasivo OSINT - Inicio Linux / Qubes OS"
echo "======================================================"
echo ""

# ============================================================
# [1] Dependencias del sistema (Debian/Ubuntu)
# ============================================================
echo "[1/5] Verificando dependencias del sistema..."

# Verificar que Python 3 este instalado
if ! command -v python3 &>/dev/null; then
  echo "  [ERROR] Python 3 no encontrado."
  echo "  Instalar con: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
  exit 1
fi

# Verificar que Node.js este instalado
if ! command -v node &>/dev/null; then
  echo "  [ERROR] Node.js no encontrado."
  echo "  Instalar con: sudo apt update && sudo apt install -y nodejs npm"
  exit 1
fi

# Verificar que npm este instalado
if ! command -v npm &>/dev/null; then
  echo "  [ERROR] npm no encontrado."
  echo "  Instalar con: sudo apt update && sudo apt install -y npm"
  exit 1
fi

# En Debian/Ubuntu, lxml y reportlab necesitan librerias C del sistema.
# Intentamos instalarlas automaticamente si tenemos sudo.
# Si no tenemos sudo, seguimos de todas formas (puede funcionar si ya estan).
NEED_SYS_PKGS=false
python3 -c "import lxml" 2>/dev/null || NEED_SYS_PKGS=true

if [ "$NEED_SYS_PKGS" = true ]; then
  echo "  Instalando dependencias C del sistema para lxml/reportlab..."
  if command -v sudo &>/dev/null; then
    sudo apt-get install -y -q \
      python3-venv python3-dev \
      libxml2-dev libxslt1-dev \
      build-essential \
      2>/dev/null || echo "  (Advertencia: no se pudieron instalar paquetes del sistema. Continuando de todas formas.)"
  else
    echo "  (Sin sudo disponible. Si pip falla al instalar lxml, ejecutar:"
    echo "   sudo apt install python3-dev libxml2-dev libxslt1-dev build-essential)"
  fi
fi

echo "  Python: $(python3 --version)"
echo "  Node:   $(node --version)"
echo "  npm:    $(npm --version)"

# ============================================================
# [2] Entorno virtual Python
# ============================================================
if [ ! -d "$VENV_DIR" ]; then
  echo ""
  echo "[2/5] Creando entorno virtual Python..."
  python3 -m venv "$VENV_DIR"
else
  echo ""
  echo "[2/5] Entorno virtual existente encontrado."
fi

# Activar venv
source "$VENV_DIR/bin/activate"

# ============================================================
# [3] Dependencias Python
# ============================================================
echo ""
echo "[3/5] Instalando dependencias backend..."
pip install -q --upgrade pip
pip install -q -r "$SCRIPT_DIR/requirements.txt"

if [ "$INSTALL_SOCIAL" = true ]; then
  echo "  Instalando dependencias Social OSINT (maigret + holehe)..."
  pip install -q "maigret>=0.4.4" "holehe>=1.8"
  echo "  [OK] maigret y holehe instalados"
fi

# ============================================================
# [4] Base de datos
# ============================================================
echo ""
echo "[4/5] Verificando base de datos..."
python "$SCRIPT_DIR/migrate_social_fields.py" || true

# ============================================================
# [5] Iniciar servidores
# ============================================================

# Leer HOST y PORT del .env (si existe)
HOST="127.0.0.1"
PORT="8000"
if [ -f "$SCRIPT_DIR/.env" ]; then
  ENVHOST=$(grep -E "^HOST=" "$SCRIPT_DIR/.env" | cut -d= -f2 | tr -d ' \r')
  ENVPORT=$(grep -E "^PORT=" "$SCRIPT_DIR/.env" | cut -d= -f2 | tr -d ' \r')
  [ -n "$ENVHOST" ] && HOST="$ENVHOST"
  [ -n "$ENVPORT" ] && PORT="$ENVPORT"
fi

# --- Modo produccion ---
if [ "$PROD_MODE" = true ]; then
  echo ""
  echo "[5/5] Compilando frontend React..."
  cd "$FRONTEND_DIR"
  npm install --silent 2>/dev/null
  npm run build
  cd "$SCRIPT_DIR"
  echo ""
  echo "======================================================="
  echo "  Servidor listo en: http://${HOST}:${PORT}"
  echo "  (Abre tu navegador en esa URL)"
  echo "======================================================="
  echo ""
  exec uvicorn app.main:app --host "$HOST" --port "$PORT"
fi

# --- Modo desarrollo ---
echo ""
echo "[5/5] Iniciando servidores de desarrollo..."

# Instalar node_modules si no existen
if [ ! -d "$FRONTEND_DIR/node_modules" ]; then
  echo "  Instalando dependencias frontend (npm install)..."
  cd "$FRONTEND_DIR"
  npm install --silent 2>/dev/null
  cd "$SCRIPT_DIR"
fi

echo ""
echo "======================================================="
echo "  Backend  en: http://${HOST}:${PORT}"
echo "  Frontend en: http://localhost:5173"
echo ""
echo "  Abri el navegador en: http://localhost:5173"
echo "  Ctrl+C para detener todo"
echo "======================================================="
echo ""

# Cleanup al Ctrl+C
cleanup() {
  echo ""
  echo "Deteniendo servidores..."
  kill $BACKEND_PID $FRONTEND_PID 2>/dev/null || true
  exit 0
}
trap cleanup SIGINT SIGTERM

# Iniciar backend
uvicorn app.main:app --host "$HOST" --port "$PORT" --reload &
BACKEND_PID=$!

# Iniciar frontend
cd "$FRONTEND_DIR"
npm run dev &
FRONTEND_PID=$!
cd "$SCRIPT_DIR"

# Esperar indefinidamente
wait
