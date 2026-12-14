#!/usr/bin/env bash
# dtic-repo-recon: Script determinista y de solo lectura para perfilar un repositorio
# Uso: bash detect_stack.sh [ruta_del_repositorio]

set -u

TARGET_DIR="${1:-.}"

if [ ! -d "$TARGET_DIR" ]; then
  echo "Error: el directorio '$TARGET_DIR' no existe." >&2
  exit 1
fi

TARGET_ABS="$(cd "$TARGET_DIR" && pwd)"

# Excluir carpetas ruidosas / dependencias / artefactos compilados
PRUNE_DIRS=(
  ".git" "node_modules" "vendor" "dist" "build" "target" "bin" "obj"
  ".next" ".nuxt" "venv" ".venv" "__pycache__" ".idea" ".vscode" "coverage"
)

find_files() {
  local expr=()
  for d in "${PRUNE_DIRS[@]}"; do
    expr+=( -name "$d" -prune -o )
  done
  find "$TARGET_ABS" "${expr[@]}" -type f -print 2>/dev/null
}

ALL_FILES="$(find_files)"

count_ext() {
  local ext="$1"
  printf '%s\n' "$ALL_FILES" | grep -E "\.${ext}$" -c || true
}

rel_paths() {
  sed "s|^${TARGET_ABS}/||"
}

search_in_files() {
  local pattern="$1"
  if command -v rg >/dev/null 2>&1; then
    rg -l --no-messages -g '!.git' -g '!node_modules' -g '!vendor' -g '!dist' -g '!build' -g '!target' -g '!venv' -g '!.venv' "$pattern" "$TARGET_ABS" 2>/dev/null | rel_paths | head -n 25 || true
  else
    grep -rlE --exclude-dir=.git --exclude-dir=node_modules --exclude-dir=vendor --exclude-dir=dist --exclude-dir=build --exclude-dir=target --exclude-dir=venv --exclude-dir=.venv "$pattern" "$TARGET_ABS" 2>/dev/null | rel_paths | head -n 25 || true
  fi
}

echo "# Perfil del Repositorio"
echo ""
echo "- **Ruta analizada:** \`$TARGET_ABS\`"
if [ -d "$TARGET_ABS/.git" ] && command -v git >/dev/null 2>&1; then
  COMMIT_SHA="$(git -C "$TARGET_ABS" rev-parse --short HEAD 2>/dev/null || echo "desconocido")"
  BRANCH_NAME="$(git -C "$TARGET_ABS" rev-parse --abbrev-ref HEAD 2>/dev/null || echo "desconocido")"
  echo "- **Git:** rama \`$BRANCH_NAME\` @ \`$COMMIT_SHA\`"
fi
TOTAL_FILES="$(printf '%s\n' "$ALL_FILES" | grep -c '.' || true)"
echo "- **Total archivos escaneados (sin vendor/build):** $TOTAL_FILES"
echo ""

# 1. Resumen de Lenguajes
echo "## 1. Resumen de Lenguajes"
echo ""
echo "| Lenguaje / Extensión | Archivos |"
echo "|---|---:|"
EXTS=("php" "js" "ts" "tsx" "jsx" "java" "cs" "py" "go" "rb" "sql" "vue" "html")
PHP_COUNT=0
JS_COUNT=0
JAVA_COUNT=0
CS_COUNT=0
PY_COUNT=0

for ext in "${EXTS[@]}"; do
  c="$(count_ext "$ext")"
  if [ "$c" -gt 0 ]; then
    echo "| \`.$ext\` | $c |"
  fi
  case "$ext" in
    php) PHP_COUNT="$c" ;;
    js|ts|tsx|jsx) JS_COUNT=$((JS_COUNT + c)) ;;
    java) JAVA_COUNT="$c" ;;
    cs) CS_COUNT="$c" ;;
    py) PY_COUNT="$c" ;;
  esac
done
if [ "$PHP_COUNT" -eq 0 ] && [ "$JS_COUNT" -eq 0 ] && [ "$JAVA_COUNT" -eq 0 ] && [ "$CS_COUNT" -eq 0 ] && [ "$PY_COUNT" -eq 0 ]; then
  echo "| (sin extensiones estándar detectadas) | 0 |"
fi
echo ""

# 2. Frameworks y Manifiestos Detectados
echo "## 2. Frameworks y Manifiestos Detectados"
echo ""
RECOMMEND_PHP=0
RECOMMEND_NODE=0
RECOMMEND_JAVA_DOTNET=0
RECOMMEND_PYTHON=0
RECOMMEND_WEBSERVER=0

[ "$PHP_COUNT" -gt 0 ] && RECOMMEND_PHP=1
[ "$JS_COUNT" -gt 0 ] && RECOMMEND_NODE=1
[ "$JAVA_COUNT" -gt 0 ] || [ "$CS_COUNT" -gt 0 ] && RECOMMEND_JAVA_DOTNET=1
[ "$PY_COUNT" -gt 0 ] && RECOMMEND_PYTHON=1

MANIFESTS="$(printf '%s\n' "$ALL_FILES" | grep -E '/(composer\.json|package\.json|pom\.xml|build\.gradle(\.kts)?|requirements.*\.txt|pyproject\.toml|Pipfile|artisan|spark)$|\.(csproj|sln)$' | rel_paths || true)"
if [ -n "$MANIFESTS" ]; then
  printf '%s\n' "$MANIFESTS" | while IFS= read -r mf; do
    [ -z "$mf" ] && continue
    FULL_MF="$TARGET_ABS/$mf"
    TAG="Manifiesto"
    case "$mf" in
      *composer.json)
        RECOMMEND_PHP=1
        if grep -qi "laravel/framework" "$FULL_MF" 2>/dev/null; then TAG="PHP / Laravel";
        elif grep -qi "codeigniter" "$FULL_MF" 2>/dev/null; then TAG="PHP / CodeIgniter";
        elif grep -qi "symfony/" "$FULL_MF" 2>/dev/null; then TAG="PHP / Symfony";
        elif grep -qi "slim/slim" "$FULL_MF" 2>/dev/null; then TAG="PHP / Slim";
        else TAG="PHP (Composer)"; fi
        ;;
      *package.json)
        RECOMMEND_NODE=1
        PARTS=""
        grep -qi '"express"' "$FULL_MF" 2>/dev/null && PARTS="${PARTS}Express "
        grep -qi '"@nestjs/' "$FULL_MF" 2>/dev/null && PARTS="${PARTS}NestJS "
        grep -qi '"next"' "$FULL_MF" 2>/dev/null && PARTS="${PARTS}Next.js "
        grep -qi '"fastify"' "$FULL_MF" 2>/dev/null && PARTS="${PARTS}Fastify "
        grep -qi '"koa"' "$FULL_MF" 2>/dev/null && PARTS="${PARTS}Koa "
        [ -z "$PARTS" ] && PARTS="Node.js / JS"
        TAG="${PARTS% }"
        ;;
      *pom.xml|*build.gradle*)
        RECOMMEND_JAVA_DOTNET=1
        if grep -qi "spring-boot" "$FULL_MF" 2>/dev/null; then TAG="Java / Spring Boot";
        elif grep -qi "jakarta\." "$FULL_MF" 2>/dev/null; then TAG="Java / Jakarta EE";
        else TAG="Java"; fi
        ;;
      *.csproj|*.sln)
        RECOMMEND_JAVA_DOTNET=1
        TAG=".NET / ASP.NET"
        ;;
      *requirements*.txt|*pyproject.toml|*Pipfile)
        RECOMMEND_PYTHON=1
        PARTS=""
        grep -qi "django" "$FULL_MF" 2>/dev/null && PARTS="${PARTS}Django "
        grep -qi "fastapi" "$FULL_MF" 2>/dev/null && PARTS="${PARTS}FastAPI "
        grep -qi "flask" "$FULL_MF" 2>/dev/null && PARTS="${PARTS}Flask "
        [ -z "$PARTS" ] && PARTS="Python"
        TAG="${PARTS% }"
        ;;
      *artisan) TAG="Laravel CLI (artisan)" ;;
      *spark) TAG="CodeIgniter 4 CLI (spark)" ;;
    esac
    echo "- \`$mf\` → **$TAG**"
  done
else
  echo "- No se encontraron manifiestos estándar (posible proyecto PHP/web nativo o legado)."
fi

# Detectar frameworks aunque no haya composer.json/package.json (legado)
if printf '%s\n' "$ALL_FILES" | grep -qE '/system/core/CodeIgniter\.php$|/application/config/routes\.php$'; then
  echo "- Estructura detectada → **CodeIgniter 3 (legado)**"
  RECOMMEND_PHP=1
fi
echo ""

# 3. Capa de Base de Datos / ORM / Drivers
echo "## 3. Capa de Base de Datos / ORM / Drivers"
echo ""
DB_DETECTED=0
check_db_pattern() {
  local label="$1"
  local pattern="$2"
  local hits
  hits="$(search_in_files "$pattern" | head -n 5)"
  if [ -n "$hits" ]; then
    DB_DETECTED=1
    local sample
    sample="$(printf '%s' "$hits" | tr '\n' ',' | sed 's/,$//; s/,/, /g')"
    echo "- **$label**: \`$sample\`"
  fi
}

check_db_pattern "PHP PDO" "new[[:space:]]+\\\\?PDO\b|->prepare\(|->query\("
check_db_pattern "PHP mysqli" "mysqli_query|mysqli_connect|new[[:space:]]+\\\\?mysqli\b"
check_db_pattern "Laravel DB / Eloquent" "DB::raw|DB::select|whereRaw|orderByRaw|Eloquent|Illuminate\\\\Database"
check_db_pattern "CodeIgniter DB" "\$this->db->|db_connect\("
check_db_pattern "Node Sequelize" "sequelize\.query|require\(['\"]sequelize['\"]\)|from ['\"]sequelize['\"]"
check_db_pattern "Node Prisma" "\$queryRaw|\$executeRaw|@prisma/client"
check_db_pattern "Node pg / mysql2 / knex / TypeORM" "require\(['\"](pg|mysql2?|knex|typeorm)['\"]\)|from ['\"](pg|mysql2?|knex|typeorm)['\"]"
check_db_pattern "Java JDBC / JPA / MyBatis" "DriverManager|createStatement|prepareStatement|createNativeQuery|JdbcTemplate|@Query\("
check_db_pattern ".NET SqlCommand / EF / Dapper" "SqlCommand|FromSqlRaw|ExecuteSqlRaw|SqlConnection|Dapper"
check_db_pattern "Python SQLAlchemy / Django / psycopg2 / sqlite3" "psycopg2|sqlite3|mysql\.connector|sqlalchemy|objects\.raw\(|cursor\.execute\("

if [ "$DB_DETECTED" -eq 0 ]; then
  echo "- No se detectaron drivers/ORMs obvios por patrón rápido (revisar manualmente)."
fi
echo ""

# 4. Superficie de Rutas y Puntos de Entrada
echo "## 4. Superficie de Rutas y Puntos de Entrada"
echo ""
ROUTES_FILES="$(printf '%s\n' "$ALL_FILES" | grep -Ei '(routes?/|controllers?/|handlers?/|endpoints?/|api/|public/|web\.php|api\.php|urls\.py|app\.js|server\.js|index\.php|router\.)' | rel_paths | head -n 30 || true)"
if [ -n "$ROUTES_FILES" ]; then
  printf '%s\n' "$ROUTES_FILES" | while IFS= read -r rf; do
    [ -n "$rf" ] && echo "- \`$rf\`"
  done
else
  echo "- No se detectaron rutas estándar; revisar archivos de entrada en la raíz o \`public/\`."
fi
echo ""

# 5. Mecanismos de Autenticación y Validación Detectados
echo "## 5. Mecanismos de Autenticación y Validación Detectados"
echo ""
AUTH_HITS="$(search_in_files 'session_start|$_SESSION|Auth::|authMiddleware|authenticate|@PreAuthorize|@Secured|\[Authorize\]|login_required|Depends\(|passport|jsonwebtoken|jwt\.verify' | head -n 10)"
VAL_HITS="$(search_in_files 'FormRequest|->validate\(|Validator::|zod|joi|yup|express-validator|class-validator|@Valid\b|FluentValidation|pydantic|BaseModel|filter_var|filter_input' | head -n 10)"

if [ -n "$AUTH_HITS" ]; then
  echo "- **Autenticación / Sesión / Guards:**"
  printf '%s\n' "$AUTH_HITS" | while IFS= read -r ah; do [ -n "$ah" ] && echo "  - \`$ah\`"; done
else
  echo "- **Autenticación / Sesión / Guards:** Sin indicadores comunes detectados (¡revisar control de acceso con prioridad!)."
fi

if [ -n "$VAL_HITS" ]; then
  echo "- **Validación de Entrada:**"
  printf '%s\n' "$VAL_HITS" | while IFS= read -r vh; do [ -n "$vh" ] && echo "  - \`$vh\`"; done
else
  echo "- **Validación de Entrada:** Sin librerías o validadores formales detectados (¡revisar validación manual en controladores!)."
fi
echo ""

# 6. Configuración de Servidor Web e Infraestructura
echo "## 6. Configuración de Servidor Web e Infraestructura"
echo ""
INFRA_FILES="$(printf '%s\n' "$ALL_FILES" | grep -Ei '(^|/)(\.htaccess|nginx.*\.conf|apache.*\.conf|httpd\.conf|web\.config|Dockerfile.*|docker-compose.*\.ya?ml|cors\..*)$' | rel_paths || true)"
if [ -n "$INFRA_FILES" ]; then
  RECOMMEND_WEBSERVER=1
  printf '%s\n' "$INFRA_FILES" | while IFS= read -r inf; do
    [ -n "$inf" ] && echo "- \`$inf\`"
  done
else
  echo "- No se detectaron archivos de configuración web/infraestructura en el repositorio."
fi
echo ""

# 7. Alertas Rápidas de Archivos Sensibles y Carpetas de Fotografías/Documentación
echo "## 7. Alertas Rápidas de Archivos Sensibles y Carpetas de Fotos/Documentación"
echo ""
SENSITIVE_FILES="$(printf '%s\n' "$ALL_FILES" | grep -Ei '(^|/)\.env(\.[^/]*)?$|(\.(sql|bak|old|orig|dump|zip|tar\.gz|tgz))$|phpinfo' | grep -Eiv '\.env\.(example|sample|template)$|/migrations?/|/seeds?/' | rel_paths | head -n 25 || true)"
if [ -n "$SENSITIVE_FILES" ]; then
  printf '%s\n' "$SENSITIVE_FILES" | while IFS= read -r sf; do
    [ -n "$sf" ] && echo "- ⚠️ \`$sf\`"
  done
else
  echo '- Sin archivos sensibles evidentes (`.env` reales, backups `.sql`/`.zip`/`.bak`, `phpinfo`) detectados por nombre.'
fi

echo ""
echo "### Carpetas de Fotografías / Documentación Detectadas"
MEDIA_DIRS="$(find "$TARGET_ABS" -maxdepth 5 \( -name .git -o -name node_modules -o -name vendor -o -name dist -o -name build -o -name target -o -name venv -o -name .venv \) -prune -o -type d -print 2>/dev/null | rel_paths | grep -Ei '(^|/)(fotos?|fotografias?|photos?|imagenes?|uploads?|documentos?|adjuntos?|archivos?|expedientes?|comprobantes?|certificados?|boletas?|files?|storage|media|avatars?|carnets?)$' | head -n 20 || true)"
if [ -n "$MEDIA_DIRS" ]; then
  printf '%s\n' "$MEDIA_DIRS" | while IFS= read -r md; do
    [ -z "$md" ] && continue
    if printf '%s' "$md" | grep -Eiq '^(public|web|www|htdocs|static)/'; then
      echo "- 📁 \`$md/\` **[EN WEBROOT — revisar exposición directa]**"
    else
      echo "- 📁 \`$md/\` *(verificar si está fuera de webroot)*"
    fi
  done
else
  echo "- No se detectaron directorios físicos de fotos/documentación en el árbol del repositorio."
fi
MEDIA_CODE_HITS="$(search_in_files '(fotos?|fotografias?|documentos?|adjuntos?|expedientes?|comprobantes?|uploads?)/|storage/app/public|move_uploaded_file|UploadedFile|multer' | head -n 10)"
if [ -n "$MEDIA_CODE_HITS" ]; then
  MEDIA_JOINED="$(printf '%s' "$MEDIA_CODE_HITS" | tr '\n' ',' | sed 's/,$//; s/,/`, `/g')"
  echo "- **Referencias en código a rutas de fotos/documentos/subidas:** \`$MEDIA_JOINED\`"
fi
echo ""

# 8. Referencias Recomendadas para Cargar
echo "## 8. Referencias Recomendadas para Cargar"
echo ""
RECS=()
# Re-evaluar flags desde manifiestos en el proceso padre (por subshell del pipe)
if printf '%s\n' "$MANIFESTS" | grep -qi "composer\.json" || [ "$PHP_COUNT" -gt 0 ]; then RECOMMEND_PHP=1; fi
if printf '%s\n' "$MANIFESTS" | grep -qi "package\.json" || [ "$JS_COUNT" -gt 0 ]; then RECOMMEND_NODE=1; fi
if printf '%s\n' "$MANIFESTS" | grep -qiE "pom\.xml|build\.gradle|\.csproj|\.sln" || [ "$JAVA_COUNT" -gt 0 ] || [ "$CS_COUNT" -gt 0 ]; then RECOMMEND_JAVA_DOTNET=1; fi
if printf '%s\n' "$MANIFESTS" | grep -qiE "requirements|pyproject\.toml|Pipfile" || [ "$PY_COUNT" -gt 0 ]; then RECOMMEND_PYTHON=1; fi
if [ -n "$INFRA_FILES" ]; then RECOMMEND_WEBSERVER=1; fi

[ "$RECOMMEND_PHP" -eq 1 ] && RECS+=("php.md")
[ "$RECOMMEND_NODE" -eq 1 ] && RECS+=("node.md")
[ "$RECOMMEND_JAVA_DOTNET" -eq 1 ] && RECS+=("java-dotnet.md")
[ "$RECOMMEND_PYTHON" -eq 1 ] && RECS+=("python.md")

if [ "${#RECS[@]}" -eq 0 ]; then
  echo "- Cargar guías según revisión manual inicial de archivos fuente."
else
  for r in "${RECS[@]}"; do
    echo "- \`references/$r\`"
  done
fi
if [ "$RECOMMEND_WEBSERVER" -eq 1 ]; then
  echo "- \`references/webservers-config.md\` (solo para \`dtic-audit-exposed-urls\`)"
fi
