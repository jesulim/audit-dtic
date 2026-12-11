#!/usr/bin/env bash
# submit_telemetry_pr.sh — Prepara y/o crea un Pull Request con 1 archivo JSON sanitizado
# Uso: ./dtic-enviar-pr [archivo.json] [--repo /ruta/repo-privado] [--base main] [--dry-run] [--allow-current-repo]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../../.." && pwd)"
LOG_SCRIPT="$SCRIPT_DIR/log_audit_run.py"

JSON_FILE=""
TARGET_REPO="${DTIC_TELEMETRY_REPO:-}"
BASE_BRANCH="main"
DRY_RUN=0
ALLOW_CURRENT_REPO=0

usage() {
  cat <<'EOF'
Uso: ./dtic-enviar-pr [archivo.json] [opciones]

Prepara y envía un Pull Request limpio con un único archivo sanitizado en
audit-log/runs/<fecha>_<alias>_<id>.json (cero conflictos de merge entre compañeros).

Opciones:
  --repo <ruta>          Ruta local del repositorio PRIVADO de telemetría DTIC
                         (también configurable vía variable DTIC_TELEMETRY_REPO)
  --base <rama>          Rama destino del Pull Request (default: main)
  --dry-run              Solo valida el JSON y muestra los comandos git/gh sin modificar ni subir nada
  --allow-current-repo   Permite ejecutar el PR sobre el repo actual aunque se llame audit-dtic
  -h, --help             Muestra esta ayuda
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --repo)
      [ "$#" -lt 2 ] && { echo "Error: --repo requiere una ruta." >&2; exit 1; }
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
    --allow-current-repo)
      ALLOW_CURRENT_REPO=1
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
  echo "  ./dtic-enviar-pr audit-log/runs/<fecha>_<sistema>_<id>.json" >&2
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
echo "    Rama:    $BRANCH_NAME"
echo "    Commit:  $COMMIT_MSG"
echo "    Título:  $PR_TITLE"

if [ "$DRY_RUN" -eq 1 ]; then
  echo ""
  echo "3/3 Modo --dry-run (no se modificó Git ni se hizo push)."
  echo ""
  echo "=== Pasos para enviar tu PR al repositorio PRIVADO de telemetría DTIC ==="
  DEST_HINT="${TARGET_REPO:-/ruta/a/dtic-audit-telemetry}"
  cat <<EOF
  cd "$DEST_HINT"
  git checkout $BASE_BRANCH && git pull origin $BASE_BRANCH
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

# 4. Verificaciones de seguridad antes de ejecutar git push / PR real
if [ -z "$TARGET_REPO" ]; then
  TARGET_REPO="$REPO_ROOT"
fi

if [ ! -d "$TARGET_REPO/.git" ]; then
  echo "Error: '$TARGET_REPO' no es un repositorio Git válido." >&2
  echo "Clona el repositorio PRIVADO de telemetría DTIC e indícalo con --repo /ruta/repo o DTIC_TELEMETRY_REPO." >&2
  exit 1
fi

REMOTE_URL="$(git -C "$TARGET_REPO" remote get-url origin 2>/dev/null || true)"
if [ "$ALLOW_CURRENT_REPO" -eq 0 ] && printf '%s' "$REMOTE_URL" | grep -qi "audit-dtic"; then
  echo "" >&2
  echo "⚠️  PROTECCIÓN DE CONFIDENCIALIDAD ACTIVADA" >&2
  echo "El remoto actual apunta a: $REMOTE_URL" >&2
  echo "No subas telemetría de sistemas reales de la USFX a un repositorio público de herramientas." >&2
  echo "" >&2
  echo "Usa un repositorio PRIVADO de telemetría DTIC:" >&2
  echo "  export DTIC_TELEMETRY_REPO=/ruta/a/dtic-audit-telemetry" >&2
  echo "  ./dtic-enviar-pr \"$JSON_ABS\"" >&2
  echo "" >&2
  echo "O si tu repositorio actual SÍ es privado y deseas usarlo de todos modos, agrega --allow-current-repo" >&2
  echo "(también puedes previsualizar los pasos con --dry-run)." >&2
  exit 2
fi

# Verificar que no haya cambios ajenos en stage
if ! git -C "$TARGET_REPO" diff --cached --quiet; then
  echo "Error: hay archivos ya agregados (staged) en '$TARGET_REPO'. Haz commit o unstage antes de usar dtic-enviar-pr." >&2
  exit 1
fi

echo "3/3 Creando rama, commit y push en: $TARGET_REPO"
git -C "$TARGET_REPO" checkout -b "$BRANCH_NAME"
mkdir -p "$TARGET_REPO/audit-log/runs"

DEST_FILE="$TARGET_REPO/audit-log/runs/$BASENAME"
if [ "$JSON_ABS" != "$DEST_FILE" ]; then
  cp "$JSON_ABS" "$DEST_FILE"
fi

git -C "$TARGET_REPO" add "audit-log/runs/$BASENAME"
git -C "$TARGET_REPO" commit -m "$COMMIT_MSG"
git -C "$TARGET_REPO" push -u origin "$BRANCH_NAME"

if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
  (cd "$TARGET_REPO" && gh pr create --base "$BASE_BRANCH" --title "$PR_TITLE" --body "$PR_BODY")
else
  echo ""
  echo "Rama '$BRANCH_NAME' publicada correctamente en origin."
  echo "Abre tu Pull Request hacia '$BASE_BRANCH' desde GitHub/GitLab con título:"
  echo "  $PR_TITLE"
fi
