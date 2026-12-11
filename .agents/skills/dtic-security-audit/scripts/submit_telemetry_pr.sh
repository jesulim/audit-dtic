#!/usr/bin/env bash
# submit_telemetry_pr.sh — Valida y envía un Pull Request con 1 archivo JSON sanitizado
# al repositorio privado de telemetría DTIC (por defecto: https://github.com/jesulim/dtic-audit-telemetry.git).
#
# Uso:
#   ./dtic-enviar-pr [archivo.json] [--remote <url>] [--repo <ruta_local>] [--base main] [--dry-run]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
LOG_SCRIPT="$SCRIPT_DIR/log_audit_run.py"

DEFAULT_TELEMETRY_REMOTE="https://github.com/jesulim/dtic-audit-telemetry.git"

JSON_FILE=""
TARGET_REPO="${DTIC_TELEMETRY_REPO:-}"
TARGET_REMOTE="${DTIC_TELEMETRY_REMOTE:-$DEFAULT_TELEMETRY_REMOTE}"
BASE_BRANCH="main"
DRY_RUN=0
ALLOW_TOOL_REPO=0
TEMP_CLONE_DIR=""

cleanup() {
  if [ -n "$TEMP_CLONE_DIR" ] && [ -d "$TEMP_CLONE_DIR" ]; then
    rm -rf "$TEMP_CLONE_DIR"
  fi
}
trap cleanup EXIT

usage() {
  cat <<EOF
Uso: ./dtic-enviar-pr [archivo.json] [opciones]

Valida y envía un Pull Request limpio con un único archivo sanitizado en
audit-log/runs/<fecha>_<alias>_<id>.json (cero conflictos de merge).

Repositorio privado vinculado por defecto:
  $DEFAULT_TELEMETRY_REMOTE

Opciones:
  --remote <url>       URL del repositorio PRIVADO de telemetría DTIC
                       (default: DTIC_TELEMETRY_REMOTE o $DEFAULT_TELEMETRY_REMOTE)
  --repo <ruta>        Usar un clon local existente del repo privado de telemetría
                       (también configurable vía variable DTIC_TELEMETRY_REPO)
  --base <rama>        Rama destino del Pull Request (default: main)
  --dry-run            Solo valida el JSON y muestra los comandos git/gh sin clonar ni subir nada
  --allow-tool-repo    Desactiva la guarda que impide subir telemetría a un repo llamado audit-dtic
  -h, --help           Muestra esta ayuda
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --remote)
      [ "$#" -lt 2 ] && { echo "Error: --remote requiere una URL." >&2; exit 1; }
      TARGET_REMOTE="$2"
      shift 2
      ;;
    --repo)
      [ "$#" -lt 2 ] && { echo "Error: --repo requiere una ruta local." >&2; exit 1; }
      TARGET_REPO="$2"
      shift 2
      ;;
    --base)
      [ "$#" -lt 2 ] && { echo "Error: --base requiere un nombre de rama." >&2; exit 1; }
      BASE_BRANCH="$2"
      shift 2
      ;;
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --allow-tool-repo|--allow-current-repo)
      ALLOW_TOOL_REPO=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    -*)
      echo "Error: opción desconocida '$1'. Usa --help." >&2
      exit 1
      ;;
    *)
      if [ -z "$JSON_FILE" ]; then
        JSON_FILE="$1"
        shift
      else
        echo "Error: argumento extra inesperado '$1'." >&2
        exit 1
      fi
      ;;
  esac
done

# 1. Resolver archivo JSON (el indicado o el más reciente en audit-log/runs/)
if [ -z "$JSON_FILE" ]; then
  SEARCH_BASE="${DTIC_AUDIT_HOME:-$REPO_ROOT}/audit-log/runs"
  if [ -d "$SEARCH_BASE" ]; then
    JSON_FILE="$(ls -1t "$SEARCH_BASE"/*.json 2>/dev/null | head -n 1 || true)"
  fi
fi

if [ -z "$JSON_FILE" ] || [ ! -f "$JSON_FILE" ]; then
  echo "Error: no se encontró ningún archivo JSON de telemetría." >&2
  echo "Ejecuta primero dtic-security-audit (o log_audit_run.py record) o pasa la ruta explícita:" >&2
  echo "  bash .agents/skills/dtic-security-audit/scripts/submit_telemetry_pr.sh audit-log/runs/<archivo>.json" >&2
  exit 1
fi

JSON_ABS="$(cd "$(dirname "$JSON_FILE")" && pwd)/$(basename "$JSON_FILE")"
BASENAME="$(basename "$JSON_ABS")"

# 2. Validación obligatoria de esquema y sanitización (bloquea URLs, IPs, secretos y código)
echo "1/3 Validando esquema y sanitización de: $BASENAME"
python3 "$LOG_SCRIPT" validate "$JSON_ABS"

# 3. Extraer metadatos estructurados para rama, commit y cuerpo del PR
META_OUT="$(python3 - "$JSON_ABS" <<'PY'
import json, re, sys
from pathlib import Path

data = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
alias = data["system_alias"]
slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", alias.strip().lower()).strip("-")[:45] or "sistema"
ts = str(data.get("timestamp", ""))[:10] or "fecha"
ts_compact = ts.replace("-", "")
run_id = str(data.get("run_id", "run"))[:12]
mode = data.get("mode", "full-audit")
fc = data.get("findings_counts") or {}
c, h, m, l = fc.get("critical", 0), fc.get("high", 0), fc.get("medium", 0), fc.get("low", 0)
stacks = ", ".join(data.get("stacks_detected") or []) or "sin especificar"
unmatched = len(data.get("unmatched_tech") or [])
gaps = len(data.get("skill_gaps") or [])

branch = f"telemetry/{slug}-{ts_compact}-{run_id}"
commit_msg = f"telemetry({alias}): registrar auditoria {ts}"
pr_title = f"telemetry({alias}): auditoria {ts} [C:{c} A:{h} M:{m} B:{l}]"
print(branch)
print(commit_msg)
print(pr_title)
print(f"{alias}|{ts}|{mode}|{c}|{h}|{m}|{l}|{stacks}|{unmatched}|{gaps}")
PY
)"

BRANCH_NAME="$(printf '%s\n' "$META_OUT" | sed -n '1p')"
COMMIT_MSG="$(printf '%s\n' "$META_OUT" | sed -n '2p')"
PR_TITLE="$(printf '%s\n' "$META_OUT" | sed -n '3p')"
META_SUMMARY="$(printf '%s\n' "$META_OUT" | sed -n '4p')"

IFS='|' read -r SYS_ALIAS RUN_DATE RUN_MODE CNT_C CNT_H CNT_M CNT_L STACKS_TXT UNMATCHED_CNT GAPS_CNT <<< "$META_SUMMARY"

PR_BODY="$(cat <<EOF
## Registro de Telemetría DTIC (Sanitizado)

- **Sistema (\`system_alias\`):** \`$SYS_ALIAS\`
- **Fecha:** \`$RUN_DATE\` | **Modo:** \`$RUN_MODE\`
- **Stacks detectados:** $STACKS_TXT
- **Hallazgos confirmados:** Críticos: **$CNT_C** | Altos: **$CNT_H** | Medios: **$CNT_M** | Bajos: **$CNT_L**
- **Aportes para mejorar la suite:** tecnologías no detectadas ($UNMATCHED_CNT), brechas de guías ($GAPS_CNT)

### Verificación automática
- [x] Validado con \`log_audit_run.py validate\` (sin URLs, IPs, secretos ni bloques de código)
- [x] PR contiene únicamente \`audit-log/runs/$BASENAME\` (cero conflictos de merge)
EOF
)"

echo "2/3 Metadatos del Pull Request preparados:"
echo "    Destino: ${TARGET_REPO:-$TARGET_REMOTE}"
echo "    Rama:    $BRANCH_NAME"
echo "    Commit:  $COMMIT_MSG"
echo "    Título:  $PR_TITLE"

if [ "$DRY_RUN" -eq 1 ]; then
  echo ""
  echo "3/3 Modo --dry-run (no se clonó, ni se modificó Git ni se hizo push)."
  echo ""
  echo "=== Pasos equivalentes hacia $TARGET_REMOTE ==="
  cat <<EOF
  git clone --depth 1 "$TARGET_REMOTE" /tmp/dtic-audit-telemetry
  cd /tmp/dtic-audit-telemetry
  git checkout -b $BRANCH_NAME
  mkdir -p audit-log/runs
  cp "$JSON_ABS" "audit-log/runs/$BASENAME"
  git add "audit-log/runs/$BASENAME"
  git commit -m "$COMMIT_MSG"
  git push -u origin $BRANCH_NAME
  gh pr create --base $BASE_BRANCH --title "$PR_TITLE" --body "Registro sanitizado de $SYS_ALIAS ($RUN_DATE)"
EOF
  exit 0
fi

# 4. Resolver repositorio destino (clon local si se pasó --repo/DTIC_TELEMETRY_REPO, o clon temporal desde TARGET_REMOTE)
WORK_REPO=""
EFFECTIVE_REMOTE="$TARGET_REMOTE"

if [ -n "$TARGET_REPO" ]; then
  if [ ! -d "$TARGET_REPO/.git" ]; then
    echo "Error: '$TARGET_REPO' no es un repositorio Git válido." >&2
    exit 1
  fi
  WORK_REPO="$TARGET_REPO"
  EFFECTIVE_REMOTE="$(git -C "$WORK_REPO" remote get-url origin 2>/dev/null || echo "$TARGET_REMOTE")"
else
  # Guarda de confidencialidad antes de clonar
  if [ "$ALLOW_TOOL_REPO" -eq 0 ] && printf '%s' "$TARGET_REMOTE" | grep -qiE '(^|/)audit-dtic(\.git)?$'; then
    echo "⚠️  PROTECCIÓN DE CONFIDENCIALIDAD: no subas telemetría al repo de herramientas ($TARGET_REMOTE)." >&2
    exit 2
  fi
  TEMP_CLONE_DIR="$(mktemp -d /tmp/dtic-telemetry-pr-XXXXXX)"
  echo "3/3 Clonando temporalmente repo privado de telemetría: $TARGET_REMOTE"
  if ! git clone --depth 1 --branch "$BASE_BRANCH" "$TARGET_REMOTE" "$TEMP_CLONE_DIR/repo" 2>/dev/null; then
    git clone --depth 1 "$TARGET_REMOTE" "$TEMP_CLONE_DIR/repo"
  fi
  WORK_REPO="$TEMP_CLONE_DIR/repo"
fi

# Guarda de confidencialidad sobre el remoto real
if [ "$ALLOW_TOOL_REPO" -eq 0 ] && printf '%s' "$EFFECTIVE_REMOTE" | grep -qiE '(^|/)audit-dtic(\.git)?$'; then
  echo "" >&2
  echo "⚠️  PROTECCIÓN DE CONFIDENCIALIDAD ACTIVADA" >&2
  echo "El remoto destino apunta al repo de herramientas: $EFFECTIVE_REMOTE" >&2
  echo "Usa el repositorio PRIVADO de telemetría: $DEFAULT_TELEMETRY_REMOTE" >&2
  exit 2
fi

# Verificar si el repo remoto aún está completamente vacío (0 commits)
if ! git -C "$WORK_REPO" rev-parse --verify HEAD >/dev/null 2>&1; then
  echo "" >&2
  echo "⚠️  El repositorio '$EFFECTIVE_REMOTE' aún no tiene ningún commit inicial en '$BASE_BRANCH'." >&2
  echo "El mantenedor debe inicializarlo una sola vez antes de recibir Pull Requests:" >&2
  echo "  mkdir dtic-audit-telemetry && cd dtic-audit-telemetry" >&2
  echo "  echo '# dtic-audit-telemetry' > README.md && mkdir -p audit-log/runs && touch audit-log/runs/.gitkeep" >&2
  echo "  git init && git branch -M main && git add . && git commit -m 'first commit'" >&2
  echo "  git remote add origin $DEFAULT_TELEMETRY_REMOTE && git push -u origin main" >&2
  exit 3
fi

# Verificar que no haya cambios ajenos en stage cuando se usa un clon local
if [ -n "$TARGET_REPO" ] && ! git -C "$WORK_REPO" diff --cached --quiet; then
  echo "Error: hay archivos ya agregados (staged) en '$WORK_REPO'. Haz commit o unstage antes de usar dtic-enviar-pr." >&2
  exit 1
fi

git -C "$WORK_REPO" checkout -b "$BRANCH_NAME"
mkdir -p "$WORK_REPO/audit-log/runs"

DEST_FILE="$WORK_REPO/audit-log/runs/$BASENAME"
if [ "$JSON_ABS" != "$DEST_FILE" ]; then
  cp "$JSON_ABS" "$DEST_FILE"
fi

git -C "$WORK_REPO" add "audit-log/runs/$BASENAME"
git -C "$WORK_REPO" commit -m "$COMMIT_MSG"
git -C "$WORK_REPO" push -u origin "$BRANCH_NAME"

if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  (cd "$WORK_REPO" && gh pr create --base "$BASE_BRANCH" --title "$PR_TITLE" --body "$PR_BODY")
else
  COMPARE_BASE="$(printf '%s' "$EFFECTIVE_REMOTE" | sed -E 's|^git@github\.com:|https://github.com/|; s|\.git$||')"
  echo ""
  echo "Rama '$BRANCH_NAME' publicada correctamente en origin."
  if printf '%s' "$COMPARE_BASE" | grep -q '^https://github\.com/'; then
    echo "Abre el Pull Request en 1 clic:"
    echo "  ${COMPARE_BASE}/compare/${BASE_BRANCH}...${BRANCH_NAME}?expand=1"
  else
    echo "Abre tu Pull Request hacia '$BASE_BRANCH' con título:"
    echo "  $PR_TITLE"
  fi
fi
