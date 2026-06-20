#!/usr/bin/env bash
# ============================================================================
#  setup.sh — Provisionador idempotente de la app de recon (Qubes-friendly)
# ----------------------------------------------------------------------------
#  Vive con la app. Al correr (a mano con ./setup.sh o enganchado al arranque
#  de la AppVM), verifica qué herramientas/deps faltan, instala SOLO lo que
#  falta y deja la app lista (y la lanza, salvo --check/--no-launch).
#
#  TEMPLATE-AGNÓSTICO: instala todo dentro de la AppVM, en un prefijo bajo
#  /home (~/.local/crawler), que persiste en AppVMs normales y se reprovisiona
#  solo en disposables. NO toca el TemplateVM ni le da red.
#
#  SEGURIDAD: descarga solo de releases oficiales del repo declarado y verifica
#  SIEMPRE el hash contra el checksums oficial de ESE release antes de usar el
#  binario (sha256 del *checksums*.txt; o SHA1 del cuerpo del release cuando el
#  proyecto no publica checksums, ej. gowitness). Sin hashes hardcodeados.
#
#  Manifiesto: tools.json (al lado de este script). Agregar algo = editar el
#  manifiesto, sin tocar este script.
#
#  Uso:
#    ./setup.sh                 provisiona lo que falte y lanza la app
#    ./setup.sh --check         provisiona/verifica pero NO lanza
#    ./setup.sh --no-launch     idem --check
#    ./setup.sh --plan          muestra qué haría (resuelve versiones) sin bajar nada
#    ./setup.sh --update        re-resuelve las "latest" y reinstala solo las que cambiaron
#    ./setup.sh --only NAME     opera solo sobre una herramienta del manifiesto (debug)
#    ./setup.sh --target template   modo OPCIONAL: copia binarios ya bajados a
#                                   /usr/local/bin y la app a /opt (offline)
#    ./setup.sh --help
#
#  Overrides por entorno (útiles para pruebas / cross):
#    CRAWLER_PREFIX, CRAWLER_MANIFEST, CRAWLER_OS, CRAWLER_ARCH,
#    CRAWLER_SKIP_NETWAIT=1, GITHUB_TOKEN (sube el rate-limit de la API).
# ============================================================================
set -euo pipefail

# --- Rutas base -------------------------------------------------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
APP_DIR="$SCRIPT_DIR"                                   # la app vive junto al script
PREFIX="${CRAWLER_PREFIX:-$HOME/.local/crawler}"
BIN_DIR="$PREFIX/bin"
VENV_DIR="$PREFIX/venv"
STATE_DIR="$PREFIX/state"
LOG_DIR="$PREFIX/log"
TMP_ROOT="$PREFIX/tmp"
MANIFEST="${CRAWLER_MANIFEST:-$APP_DIR/tools.json}"

# --- Flags ------------------------------------------------------------------
MODE_UPDATE=0
MODE_TARGET="auto"          # auto (AppVM) | template
DO_LAUNCH=1
DO_PLAN=0
ONLY=""
NETWAIT=1
[ -n "${CRAWLER_SKIP_NETWAIT:-}" ] && NETWAIT=0

# --- Colores/log ------------------------------------------------------------
if [ -t 1 ]; then C_OK=$'\033[32m'; C_WARN=$'\033[33m'; C_ERR=$'\033[31m'; C_DIM=$'\033[2m'; C_B=$'\033[1m'; C_0=$'\033[0m'
else C_OK=; C_WARN=; C_ERR=; C_DIM=; C_B=; C_0=; fi
log()  { printf '%s\n' "$*"; }
step() { printf '\n%s==>%s %s\n' "$C_B" "$C_0" "$*"; }
ok()   { printf '  %s✓%s %s\n' "$C_OK" "$C_0" "$*"; }
skip() { printf '  %s•%s %s\n' "$C_DIM" "$C_0" "$*"; }
warn() { printf '  %s!%s %s\n' "$C_WARN" "$C_0" "$*" >&2; }
err()  { printf '  %s✗%s %s\n' "$C_ERR" "$C_0" "$*" >&2; }
die()  { err "$*"; exit 1; }

usage() { sed -n '2,40p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

# --- Parseo de argumentos ---------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --update)      MODE_UPDATE=1 ;;
    --check|--no-launch) DO_LAUNCH=0 ;;
    --plan|--dry-run)    DO_PLAN=1; DO_LAUNCH=0 ;;
    --no-netwait)  NETWAIT=0 ;;
    --only)        shift; ONLY="${1:-}"; [ -n "$ONLY" ] || die "--only requiere un nombre" ;;
    --target)      shift; MODE_TARGET="${1:-}"; [ "$MODE_TARGET" = template ] || [ "$MODE_TARGET" = auto ] || die "--target debe ser 'template' o 'auto'" ;;
    -h|--help)     usage ;;
    *)             die "Argumento desconocido: $1 (usá --help)" ;;
  esac
  shift
done

# --- Detección de OS/arch (overridable) -------------------------------------
HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "${CRAWLER_OS:-$HOST_OS}" in
  linux*)            OS=linux ;;
  darwin*)           OS=darwin ;;
  *)                 OS="${CRAWLER_OS:-$HOST_OS}" ;;
esac
RAW_ARCH="${CRAWLER_ARCH:-$(uname -m)}"
case "$RAW_ARCH" in
  x86_64|amd64)      ARCH=amd64 ;;
  aarch64|arm64)     ARCH=arm64 ;;
  armv7l|armv6l|arm) ARCH=arm ;;
  i386|i686)         ARCH=386 ;;
  *)                 ARCH="$RAW_ARCH" ;;
esac
# Tokens aceptables para hacer match del asset por nombre (cada proyecto los escribe distinto).
case "$ARCH" in
  amd64) ARCH_TOKENS="amd64,x86_64,x86-64" ;;
  arm64) ARCH_TOKENS="arm64,aarch64" ;;
  386)   ARCH_TOKENS="386,i386,i686" ;;
  *)     ARCH_TOKENS="$ARCH" ;;
esac
case "$OS" in
  darwin) OS_TOKENS="darwin,macos,osx" ;;
  *)      OS_TOKENS="$OS" ;;
esac

# --- Prerrequisitos del host (en linux, apt-install lo que falte) -----------
have() { command -v "$1" >/dev/null 2>&1; }
APT_UPDATED=0
apt_install() {
  # apt-get install idempotente; en AppVM Qubes el 'user' tiene sudo sin password.
  local pkgs="$*"
  [ -n "$pkgs" ] || return 0
  if ! have apt-get; then warn "apt-get no disponible; no puedo instalar: $pkgs"; return 1; fi
  local SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
  if [ "$APT_UPDATED" -eq 0 ]; then $SUDO apt-get update -qq || true; APT_UPDATED=1; fi
  # shellcheck disable=SC2086
  $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $pkgs
}

ensure_host_prereqs() {
  step "Prerrequisitos del host"
  local missing=()
  have curl     || missing+=(curl)
  have unzip    || missing+=(unzip)
  have tar      || missing+=(tar)
  have sha256sum|| missing+=(coreutils)
  have python3  || missing+=(python3)
  # python3 -m venv requiere python3-venv en Debian
  if have python3 && ! python3 -c 'import venv' 2>/dev/null; then missing+=(python3-venv); fi
  if [ "${#missing[@]}" -gt 0 ]; then
    if [ "$HOST_OS" = linux ]; then
      warn "faltan: ${missing[*]} → instalando con apt"
      apt_install ca-certificates "${missing[@]}" || die "no pude instalar prerrequisitos"
    else
      warn "faltan (no-linux, no apt): ${missing[*]} — seguí bajo tu responsabilidad"
    fi
  fi
  have curl     || die "curl es obligatorio"
  have sha256sum|| die "sha256sum es obligatorio"
  have python3  || die "python3 es obligatorio (parsea el manifiesto)"
  ok "host listo (curl, sha256sum, python3, tar/unzip)"
}

# --- Espera de red (Qubes: rc.local puede correr antes del ruteo end-to-end) -
wait_for_network() {
  [ "$NETWAIT" -eq 1 ] || return 0
  [ "$HOST_OS" = linux ] || return 0          # solo tiene sentido en la AppVM real
  step "Esperando red"
  # nm-online no necesita curl (puede faltar en el primer boot, justo lo que apt instala).
  have nm-online && nm-online -q -t 30 >/dev/null 2>&1 || true
  local i
  for i in $(seq 1 30); do
    # curl si está; si no, ping (no asumir que curl ya está instalado).
    if { have curl && curl -fsS --max-time 5 -I https://github.com >/dev/null 2>&1; } \
       || { have ping && ping -c1 -W2 1.1.1.1 >/dev/null 2>&1; }; then
      ok "red OK"; return 0
    fi
    sleep 2
  done
  warn "sin conectividad confirmada tras ~60s; sigo igual (puede fallar si hay que descargar)"
}

# --- Manifiesto: lo lee python3 y lo emite como líneas separadas por US (\x1f)
read_manifest() {
  python3 - "$MANIFEST" <<'PY'
import json, sys
sys.stdout.reconfigure(newline="")   # sin traducción \n->\r\n (Windows); LF limpio para bash
US = "\x1f"
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
def g(t, k, default=""):
    v = t.get(k, default)
    if isinstance(v, list): return ",".join(str(x) for x in v)
    return "" if v is None else str(v)
for t in d.get("tools", []):
    print(US.join([
        g(t, "name"), g(t, "type"), g(t, "repo"), g(t, "version", "latest"),
        g(t, "binary_name") or g(t, "name"), g(t, "module"), g(t, "package"),
        g(t, "requirements"), g(t, "packages"), g(t, "apt_runtime"),
        g(t, "version_flag", "-version"), g(t, "verify", "sha256-asset"),
    ]))
PY
}
manifest_app() { python3 - "$MANIFEST" "$1" <<'PY'
import json, sys
sys.stdout.reconfigure(newline="")
with open(sys.argv[1], encoding="utf-8") as fh:
    d = json.load(fh)
print(d.get("app", {}).get(sys.argv[2], ""))
PY
}

# --- GitHub API -------------------------------------------------------------
gh_curl() {
  local auth=()
  [ -n "${GITHUB_TOKEN:-}" ] && auth=(-H "Authorization: Bearer $GITHUB_TOKEN")
  curl -fsSL -H "Accept: application/vnd.github+json" "${auth[@]}" "$@"
}

# Resuelve la release y guarda el JSON en $1. version='latest' o 'x.y.z'.
resolve_release() {
  local repo="$1" version="$2" out="$3"
  if [ "$version" = latest ]; then
    gh_curl "https://api.github.com/repos/$repo/releases/latest" -o "$out"
  else
    # Probar tag con y sin 'v' (gowitness no usa 'v', PD/ffuf/gau sí)
    gh_curl "https://api.github.com/repos/$repo/releases/tags/v$version" -o "$out" 2>/dev/null \
      || gh_curl "https://api.github.com/repos/$repo/releases/tags/$version" -o "$out"
  fi
}
release_tag()  { python3 -c 'import json,sys;sys.stdout.reconfigure(newline="");print(json.load(open(sys.argv[1],encoding="utf-8")).get("tag_name",""))' "$1"; }
release_body() { python3 -c 'import json,sys;b=(json.load(open(sys.argv[1],encoding="utf-8")).get("body","") or "");sys.stdout.buffer.write(b.encode("utf-8","replace"))' "$1"; }

# Elige un asset del JSON. $2 = checksums|platform. Imprime "nombre\tURL" o vacío.
pick_asset() {
  python3 - "$1" "$2" "$OS_TOKENS" "$ARCH_TOKENS" <<'PY'
import json, sys
sys.stdout.reconfigure(newline="")
js, kind, os_tokens, arch_tokens = sys.argv[1], sys.argv[2], sys.argv[3].split(","), sys.argv[4].split(",")
with open(js, encoding="utf-8") as fh:
    d = json.load(fh)
assets = [(a.get("name", ""), a.get("browser_download_url", "")) for a in d.get("assets", [])]
def is_checksums(n):
    l = n.lower()
    return ("checksum" in l) and l.endswith(".txt")
def is_sig(n):
    return n.lower().endswith((".asc", ".sig", ".pem", ".minisig", ".sbom", ".json", ".sha256", ".md5"))
if kind == "checksums":
    for n, u in assets:
        if is_checksums(n):
            print(n + "\t" + u); break
    sys.exit(0)
# platform: el mejor asset que matchea OS y arch, sin ser checksums/firma
def score(n):
    l = n.lower()
    if is_checksums(n) or is_sig(n): return -1
    if not any(t in l for t in os_tokens): return -1
    if not any(t in l for t in arch_tokens): return -1
    s = 10
    if l.endswith((".zip", ".tar.gz", ".tgz")): s += 5     # preferir archivo a binario suelto
    return s
best, best_s = None, -1
for n, u in assets:
    sc = score(n)
    # desempate: el nombre más corto (evita variantes raras tipo -fips, -sdk)
    if sc > best_s or (sc == best_s and best and len(n) < len(best[0])):
        best, best_s = (n, u), sc
if best and best_s >= 0:
    print(best[0] + "\t" + best[1])
PY
}

# --- Estado (idempotencia sin ejecutar el binario) --------------------------
state_get() { cat "$STATE_DIR/$1" 2>/dev/null || true; }
state_set() { printf '%s\n' "$2" > "$STATE_DIR/$1"; }
norm_ver()  { printf '%s' "${1#v}"; }   # quita 'v' inicial para comparar

# --- Verificación de integridad ---------------------------------------------
verify_sha256_asset() {  # $1 archivo  $2 checksums.txt  $3 nombre_asset
  local expected actual
  expected="$(awk -v f="$3" '{n=$2; sub(/^\*/,"",n); if(n==f){print $1; exit}}' "$2")"
  [ -n "$expected" ] || { err "no encontré $3 en el checksums"; return 1; }
  actual="$(sha256sum "$1" | awk '{print $1}')"
  [ "$expected" = "$actual" ] || { err "sha256 NO coincide ($3): esperado $expected, obtenido $actual"; return 1; }
  return 0
}
verify_sha1_body() {     # $1 archivo  $2 cuerpo_release  $3 token plataforma (linux-amd64)
  local expected actual
  expected="$(grep -iE "[0-9a-f]{40}[[:space:]]+[^[:space:]]*$3" "$2" | grep -ioE '[0-9a-f]{40}' | head -1)"
  [ -n "$expected" ] || { err "no encontré un SHA1 para '$3' en el cuerpo del release"; return 1; }
  actual="$(sha1sum "$1" | awk '{print $1}')"
  [ "$expected" = "$actual" ] || { err "sha1 NO coincide: esperado $expected, obtenido $actual"; return 1; }
  return 0
}

# --- Extracción / colocación del binario ------------------------------------
place_binary() {  # $1 archivo_descargado  $2 nombre_binario  $3 formato(zip|tar.gz|raw)
  local src="$1" bin="$2" fmt="$3" ex; ex="$(mktemp -d "$TMP_ROOT/ex.XXXXXX")"
  case "$fmt" in
    zip)    unzip -oq "$src" -d "$ex" ;;
    tar.gz) tar -xzf "$src" -C "$ex" ;;
    raw)    cp "$src" "$ex/$bin" ;;
  esac
  local found
  found="$(find "$ex" -type f -name "$bin" 2>/dev/null | head -1 || true)"
  if [ -z "$found" ]; then
    # fallback: primer ejecutable que no sea doc/licencia/checksum
    found="$(find "$ex" -maxdepth 3 -type f \
      ! -iname '*.md' ! -iname 'license*' ! -iname '*.txt' ! -iname 'readme*' 2>/dev/null | head -1 || true)"
  fi
  [ -n "$found" ] || { rm -rf "$ex"; err "no encontré el binario '$bin' dentro del paquete"; return 1; }
  install -m 0755 -D "$found" "$BIN_DIR/$bin" 2>/dev/null || { cp "$found" "$BIN_DIR/$bin" && chmod 0755 "$BIN_DIR/$bin"; }
  rm -rf "$ex"
}

# ============================================================================
#  Instaladores por tipo
# ============================================================================
install_go_binary() {  # name type repo version binary apt_runtime verify version_flag
  local name="$1" repo="$2" version="$3" bin="$4" apt_runtime="$5" verify="$6"

  # Atajo idempotente SIN red (spec: el boot solo verifica presencia). Solo consultamos
  # la API de GitHub cuando hace falta: --update, falta el binario, o cambió la versión fija.
  if [ "$MODE_UPDATE" -eq 0 ] && [ "$DO_PLAN" -eq 0 ] && [ -s "$BIN_DIR/$bin" ] && [ -n "$(state_get "$name")" ]; then
    if [ "$version" = latest ] || [ "$(norm_ver "$(state_get "$name")")" = "$(norm_ver "$version")" ]; then
      skip "$name presente ($(state_get "$name"))"; return 0
    fi
  fi

  local rel; rel="$(mktemp "$TMP_ROOT/rel.XXXXXX")"
  resolve_release "$repo" "$version" "$rel" || { err "$name: no pude resolver la release de $repo"; rm -f "$rel"; return 1; }
  local tag desired; tag="$(release_tag "$rel")"; desired="${tag:-$version}"

  # ¿Ya está en la versión deseada? (caso --update sin cambios)
  local cur; cur="$(state_get "$name")"
  if [ -s "$BIN_DIR/$bin" ] && [ "$(norm_ver "$cur")" = "$(norm_ver "$desired")" ]; then
    skip "$name ya en $desired"; rm -f "$rel"; return 0
  fi

  if [ "$DO_PLAN" -eq 1 ]; then
    local pa pname; pa="$(pick_asset "$rel" platform)"; pname="${pa%%$'\t'*}"
    log "  $name: instalaría $desired  (asset: ${pname:-<sin asset $OS/$ARCH>})  verify=$verify"
    rm -f "$rel"; return 0
  fi

  # Elegir asset de plataforma + checksums
  local pa pname purl; pa="$(pick_asset "$rel" platform)"
  pname="${pa%%$'\t'*}"; purl="${pa#*$'\t'}"
  [ -n "$pname" ] && [ -n "$purl" ] || { err "$name: no hay asset para $OS/$ARCH en $desired"; rm -f "$rel"; return 1; }
  # Solo URLs oficiales de releases de GitHub
  case "$purl" in https://github.com/"$repo"/releases/download/*) : ;; *) err "$name: URL no oficial: $purl"; rm -f "$rel"; return 1 ;; esac

  local fmt=raw; case "$pname" in *.zip) fmt=zip ;; *.tar.gz|*.tgz) fmt=tar.gz ;; esac
  local dl; dl="$(mktemp "$TMP_ROOT/dl.XXXXXX")"
  log "  $name: descargando $pname ($desired)…"
  curl -fsSL "$purl" -o "$dl" || { err "$name: falló la descarga"; rm -f "$rel" "$dl"; return 1; }

  # Verificación de integridad (NO negociable salvo verify=none explícito)
  case "$verify" in
    sha1-body)
      local body; body="$(mktemp "$TMP_ROOT/body.XXXXXX")"; release_body "$rel" > "$body"
      verify_sha1_body "$dl" "$body" "$OS-$ARCH" || { rm -f "$rel" "$dl" "$body"; return 1; }
      rm -f "$body"; ok "$name: SHA1 verificado (cuerpo del release)" ;;
    none)
      warn "$name: INSEGURO — instalado SIN verificar checksum (verify=none)" ;;
    *)  # sha256-asset (default)
      local ca cname curl_u; ca="$(pick_asset "$rel" checksums)"
      cname="${ca%%$'\t'*}"; curl_u="${ca#*$'\t'}"
      [ -n "$cname" ] || { err "$name: el release no publica checksums.txt → REHÚSO instalar (poné verify='sha1-body'/'none' en el manifiesto si sabés lo que hacés)"; rm -f "$rel" "$dl"; return 1; }
      local chk; chk="$(mktemp "$TMP_ROOT/chk.XXXXXX")"
      curl -fsSL "$curl_u" -o "$chk" || { err "$name: no pude bajar el checksums"; rm -f "$rel" "$dl" "$chk"; return 1; }
      verify_sha256_asset "$dl" "$chk" "$pname" || { rm -f "$rel" "$dl" "$chk"; return 1; }
      rm -f "$chk"; ok "$name: sha256 verificado contra $cname" ;;
  esac

  place_binary "$dl" "$bin" "$fmt" || { rm -f "$rel" "$dl"; return 1; }
  rm -f "$rel" "$dl"
  [ -n "$apt_runtime" ] && { log "  $name: deps de runtime → ${apt_runtime//,/ }"; apt_install "${apt_runtime//,/ }" || warn "$name: no pude instalar deps de runtime (${apt_runtime})"; }
  state_set "$name" "$desired"
  ok "$name instalado: $desired → $BIN_DIR/$bin"
}

install_go_install() {  # name module version binary
  local name="$1" module="$2" version="$3" bin="$4"
  if [ "$DO_PLAN" -eq 1 ]; then log "  $name: 'go install $module@${version/latest/latest}' (requiere Go)"; return 0; fi
  local cur; cur="$(state_get "$name")"
  if [ -s "$BIN_DIR/$bin" ] && [ -n "$cur" ] && [ "$MODE_UPDATE" -eq 0 ]; then skip "$name presente ($cur)"; return 0; fi
  if ! have go && [ ! -x /usr/local/go/bin/go ]; then
    warn "$name necesita Go (no publica binarios). Instalando golang-go con apt…"
    apt_install golang-go || { err "$name: sin Go no se puede instalar; quitalo del manifiesto si no lo querés"; return 1; }
  fi
  local gobin; gobin="$(command -v go || echo /usr/local/go/bin/go)"
  log "  $name: go install $module@${version/latest/latest}…"
  GOBIN="$BIN_DIR" "$gobin" install "$module@${version}" || { err "$name: 'go install' falló"; return 1; }
  state_set "$name" "go-install:${version}"
  ok "$name instalado vía go install (verificado por el checksum-db de Go)"
}

install_apt() {  # name package binary
  local name="$1" package="$2" bin="$3"
  if [ "$DO_PLAN" -eq 1 ]; then log "  $name: apt-get install $package"; return 0; fi
  if have "$bin" || dpkg -s "$package" >/dev/null 2>&1; then
    [ "$MODE_UPDATE" -eq 1 ] && { apt_install "$package" && ok "$name actualizado ($package)"; return 0; }
    skip "$name presente ($package)"; return 0
  fi
  apt_install "$package" || { err "$name: apt-get falló"; return 1; }
  ok "$name instalado ($package)"
}

install_pip() {  # name requirements packages
  local name="$1" req="$2" packages="$3"
  local reqfile="$APP_DIR/$req" reqhash="" args=()
  [ -n "$req" ] && [ -f "$reqfile" ] && reqhash="$(sha256sum "$reqfile" | awk '{print $1}')"
  local sig="venv:${reqhash}:${packages}"
  if [ "$DO_PLAN" -eq 1 ]; then log "  $name: venv + pip install ${req:+-r $req }${packages//,/ }"; return 0; fi
  # El contenido del venv lo define requirements+packages (no hay "latest" remoto), así que
  # si la firma no cambió, está al día — incluso en --update. Para forzar, editá requirements
  # o borrá $STATE_DIR/$name. (No metemos --upgrade automático: evita upgrades no pedidos que
  # rompan el venv; pip ya es idempotente y no reinstala lo que ya satisface el requirement.)
  local cur; cur="$(state_get "$name")"
  if [ -x "$VENV_DIR/bin/python" ] && [ "$cur" = "$sig" ]; then
    skip "$name al día (venv + requirements sin cambios)"; return 0
  fi
  if [ ! -x "$VENV_DIR/bin/python" ]; then
    log "  $name: creando venv en $VENV_DIR…"
    python3 -m venv "$VENV_DIR" || die "no pude crear el venv (¿falta python3-venv?)"
  fi
  "$VENV_DIR/bin/python" -m pip install --upgrade pip -q || warn "no pude actualizar pip"
  [ -n "$req" ] && [ -f "$reqfile" ] && args+=(-r "$reqfile")
  if [ -n "$packages" ]; then IFS=',' read -r -a extra <<< "$packages"; args+=("${extra[@]}"); fi
  [ "${#args[@]}" -gt 0 ] || { warn "$name: nada para instalar"; return 0; }
  log "  $name: pip install ${args[*]}…"
  "$VENV_DIR/bin/python" -m pip install "${args[@]}" || { err "$name: pip install falló"; return 1; }
  state_set "$name" "$sig"
  ok "$name listo (venv: $VENV_DIR)"
}

# ============================================================================
#  PATH del usuario (idempotente)
# ============================================================================
setup_path() {
  step "PATH del usuario"
  export PATH="$BIN_DIR:$VENV_DIR/bin:$PATH"
  local marker="# >>> crawler bin (setup.sh) >>>"
  local block="$marker
export PATH=\"$BIN_DIR:\$PATH\"
# <<< crawler bin (setup.sh) <<<"
  local f
  for f in "$HOME/.profile" "$HOME/.bashrc"; do
    [ -e "$f" ] || continue
    if ! grep -qF "$marker" "$f" 2>/dev/null; then printf '\n%s\n' "$block" >> "$f"; ok "PATH agregado a $(basename "$f")"; else skip "PATH ya en $(basename "$f")"; fi
  done
  # Si no existe ninguno, crear .profile
  if [ ! -e "$HOME/.profile" ] && [ ! -e "$HOME/.bashrc" ]; then printf '%s\n' "$block" > "$HOME/.profile"; ok "PATH escrito en .profile"; fi
}

# ============================================================================
#  App: código presente (+ git pull best-effort) y front
# ============================================================================
ensure_app() {
  step "App"
  if [ -d "$APP_DIR/.git" ] && have git; then
    if git -C "$APP_DIR" remote get-url origin >/dev/null 2>&1; then
      log "  git pull (ff-only)…"
      git -C "$APP_DIR" pull --ff-only --quiet 2>/dev/null && ok "código actualizado" || warn "git pull omitido (sin upstream limpio)"
    else
      skip "repo git sin remote: el código ya está presente, no hay de dónde actualizar"
    fi
  else
    skip "la app ya está presente en $APP_DIR (sin git)"
  fi
}

ensure_frontend() {
  local fdir; fdir="$APP_DIR/$(manifest_app frontend_dir)"
  [ -d "$fdir" ] || { skip "sin frontend ($fdir)"; return 0; }
  step "Frontend"
  if ! have npm; then warn "npm no está; si es linux instalá nodejs/npm. Salteo el build."; return 0; fi
  # Idempotencia: rehacer ci+build solo si cambió package-lock o no hay dist
  local lock="$fdir/package-lock.json" sig=""
  [ -f "$lock" ] && sig="$(sha256sum "$lock" | awk '{print $1}')"
  local cur; cur="$(state_get frontend)"
  if [ -d "$fdir/dist" ] && [ "$cur" = "$sig" ] && [ "$MODE_UPDATE" -eq 0 ]; then skip "frontend ya construido (sin cambios)"; return 0; fi
  log "  npm ci…"; (cd "$fdir" && npm ci --silent) || { warn "npm ci falló (intento npm install)"; (cd "$fdir" && npm install --silent) || { err "npm install falló"; return 1; }; }
  log "  npm run build…"; (cd "$fdir" && npm run build --silent) || { err "build del frontend falló"; return 1; }
  state_set frontend "$sig"
  ok "frontend construido ($fdir/dist)"
}

# ============================================================================
#  Lanzar la app (backend + front), en segundo plano
# ============================================================================
# ¿Hay algo escuchando en 127.0.0.1:$1? (test TCP nativo de bash, sin depender de HTTP)
port_open() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

# Lanza un servicio en background SOLO si su puerto está libre (idempotente). Lo corre en
# una sesión nueva (setsid) y guarda el PGID, para poder matar TODO el árbol (npm->node->vite).
launch_bg() {  # $1 nombre  $2 puerto  $3... comando
  local name="$1" port="$2"; shift 2
  if port_open "$port"; then skip "$name ya escuchando en :$port (no relanzo)"; return 0; fi
  setsid bash -c 'echo $$ > "$1"; shift; exec "$@"' _ "$STATE_DIR/$name.pid" "$@" \
    >"$LOG_DIR/$name.log" 2>&1 &
  ok "$name lanzado en :$port"
}

launch_app() {
  step "Lanzar app"
  local backend port host fport fdir
  backend="$(manifest_app backend)"; port="$(manifest_app backend_port)"; host="$(manifest_app backend_host)"
  fport="$(manifest_app frontend_port)"; fdir="$APP_DIR/$(manifest_app frontend_dir)"
  : "${backend:=app.main:app}"; : "${port:=8000}"; : "${host:=127.0.0.1}"; : "${fport:=5173}"

  if [ "$HOST_OS" != linux ] || [ ! -x "$VENV_DIR/bin/python" ]; then
    warn "no lanzo automáticamente en este entorno (host=$HOST_OS / venv=$( [ -x "$VENV_DIR/bin/python" ] && echo ok || echo falta ))."
    log  "  Para correrla a mano:"
    log  "    $VENV_DIR/bin/python -m uvicorn $backend --host $host --port $port"
    log  "    npm --prefix $fdir run dev"
    return 0
  fi
  mkdir -p "$LOG_DIR"
  launch_bg backend "$port" "$VENV_DIR/bin/python" -m uvicorn "$backend" --host "$host" --port "$port"
  if have npm && [ -d "$fdir" ]; then launch_bg frontend "$fport" npm --prefix "$fdir" run dev; fi
  ok "backend http://$host:$port  ·  front http://127.0.0.1:$fport"
  log "  logs: $LOG_DIR/{backend,frontend}.log"
  log "  detener: for p in \"$STATE_DIR\"/*.pid; do kill -- -\"\$(cat \"\$p\")\" 2>/dev/null; done"
}

# ============================================================================
#  Modo OPCIONAL: --target template (relocaliza lo YA bajado, sin internet)
# ============================================================================
do_target_template() {
  step "Modo template: relocalizar a rutas de sistema (sin descargar)"
  warn "Esto MODIFICA el qube actual (copia a /usr/local/bin y /opt). Solo tiene sentido DENTRO de un template que recibió los binarios por qvm-copy."
  local SUDO=""; [ "$(id -u)" -ne 0 ] && SUDO="sudo"
  if [ -d "$BIN_DIR" ] && [ -n "$(ls -A "$BIN_DIR" 2>/dev/null)" ]; then
    $SUDO install -d /usr/local/bin
    $SUDO cp -f "$BIN_DIR"/* /usr/local/bin/ && ok "binarios → /usr/local/bin"
  else
    warn "no hay binarios en $BIN_DIR (copialos antes con qvm-copy a la AppVM, o corré el modo normal)"
  fi
  $SUDO install -d /opt/crawler
  $SUDO cp -a "$APP_DIR/." /opt/crawler/ && ok "app → /opt/crawler"
  log "  Nota: el venv de Python no es relocalizable (rutas absolutas). En el template, recreá deps con:"
  log "        python3 -m venv /opt/crawler/venv && /opt/crawler/venv/bin/pip install -r /opt/crawler/$(manifest_app requirements)"
}

# ============================================================================
#  MAIN
# ============================================================================
main() {
  log "${C_B}Provisionador Crawler${C_0}  ·  prefijo=$PREFIX  ·  os/arch=$OS/$ARCH  ·  manifiesto=$(basename "$MANIFEST")"
  [ -f "$MANIFEST" ] || die "no encuentro el manifiesto: $MANIFEST"
  mkdir -p "$BIN_DIR" "$STATE_DIR" "$LOG_DIR" "$TMP_ROOT"

  # Red ANTES de cualquier apt: en el primer boot faltan prereqs y hay que bajarlos,
  # pero el ruteo qube->sys-firewall->sys-net puede no estar listo todavía.
  [ "$DO_PLAN" -eq 0 ] && [ "$MODE_TARGET" != template ] && wait_for_network

  ensure_host_prereqs

  if [ "$MODE_TARGET" = template ]; then do_target_template; return 0; fi

  [ "$DO_PLAN" -eq 1 ] && step "PLAN (no se descarga nada)" || { [ "$MODE_UPDATE" -eq 1 ] && step "UPDATE: re-resolviendo 'latest'"; }

  # Manifiesto: materializar a un temporal y ABORTAR si el JSON es inválido. Sin esto, un
  # tools.json roto haría crashear al python del productor de la process substitution sin
  # propagar el error (set -e no aplica ahí), dejando la AppVM "provisionada" con NADA.
  local mtmp; mtmp="$(mktemp "$TMP_ROOT/manifest.XXXXXX")"
  read_manifest > "$mtmp" || die "manifiesto inválido o no parseable: $MANIFEST (revisá el JSON)"

  step "Herramientas (manifiesto)"
  local count=0
  while IFS=$'\x1f' read -r name type repo version binary module package requirements packages apt_runtime version_flag verify; do
    [ -n "$name" ] || continue
    [ -n "$ONLY" ] && [ "$ONLY" != "$name" ] && continue
    count=$((count+1))
    case "$type" in
      go_binary)  install_go_binary "$name" "$repo" "$version" "$binary" "$apt_runtime" "$verify" || warn "$name: omitido por error" ;;
      go_install) install_go_install "$name" "$module" "$version" "$binary" || warn "$name: omitido por error" ;;
      apt)        install_apt "$name" "$package" "$binary" || warn "$name: omitido por error" ;;
      pip)        install_pip "$name" "$requirements" "$packages" || warn "$name: omitido por error" ;;
      *)          warn "$name: tipo desconocido '$type'" ;;
    esac
  done < "$mtmp"
  rm -f "$mtmp"
  [ "$count" -gt 0 ] || warn "no se procesó ninguna herramienta (¿--only sin match?)"

  if [ "$DO_PLAN" -eq 1 ]; then step "Fin del plan (nada instalado)"; return 0; fi

  setup_path
  ensure_app
  ensure_frontend

  if [ "$DO_LAUNCH" -eq 1 ]; then
    launch_app
  else
    step "Listo (sin lanzar)"
    ok "todo provisionado. Para correr la app: ./setup.sh   (o ver --help)"
  fi
}

# Permite `source setup.sh` para tests unitarios de funciones sin ejecutar main.
[ "${CRAWLER_NO_MAIN:-}" = 1 ] || main "$@"
