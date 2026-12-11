---
name: dtic-audit-sqli
description: >-
  Audita vulnerabilidades de SQL Injection (CWE-89) en repositorios DTIC USFX, incluyendo drivers nativos, métodos raw de ORMs,
  cláusulas dinámicas (ORDER BY, IN, LIKE) y procedimientos almacenados. Úsala tras dtic-repo-recon para trazar flujos Source → Sink con mínimo falso positivo.
---

# DTIC Audit SQLi — Auditoría de SQL Injection (CWE-89)

Skill especializada en identificar inyecciones SQL en código fuente mediante trazado estricto **Origen → Transformación → Destino (*Source → Sink*)**, integrando la disciplina anti-falsos positivos de `security-review`, los controles sobre nombres/identificadores hacia intérpretes de `security-audit` y las defensas por parametrización de `security-and-hardening`.

## Regla 0 — Reconocimiento Previo Obligatorio

1. Verifica si ya existe un **Perfil del Repositorio** generado por `dtic-repo-recon`.
2. **Si no existe**, ejecuta primero `python3 .agents/skills/dtic-repo-recon/scripts/detect_stack.py <ruta_repo>` (en Windows `python ...`) para identificar los drivers y ORMs reales.
3. **Carga progresiva:** lee **únicamente** las guías del stack detectado:
   - PHP / Laravel / CodeIgniter / Symfony / nativo → [references/php.md](./references/php.md)
   - Node.js / Sequelize / Prisma / TypeORM / pg / mysql2 → [references/node.md](./references/node.md)
   - Java (JDBC, JPA, MyBatis) / .NET (SqlCommand, EF, Dapper) → [references/java-dotnet.md](./references/java-dotnet.md)
   - Python (Django, SQLAlchemy, psycopg2, sqlite3) → [references/python.md](./references/python.md)

## Modo 100% Pasivo y Defensivo

- Inspección estática exclusivamente sobre archivos del repositorio.
- **Prohibido** lanzar payloads contra bases de datos o URLs activas.

## Paso Opcional Determinista (`semgrep`)

Si `semgrep` está instalado localmente (`command -v semgrep`), puedes ejecutarlo de forma offline sobre el repositorio para acelerar el triage inicial, verificando siempre manualmente cada candidato antes de reportarlo. Si no está disponible, utiliza `rg`/`grep` con los patrones de la referencia del stack.

## Las 4 Superficies de Auditoría SQLi

1. **Concatenación o interpolación directa en drivers nativos**
   - Variables externas insertadas con `.`, `+`, f-strings, template literals (`` `...${x}` ``) o `sprintf`/`String.format` dentro de `mysqli_query`, `PDO::query/exec`, `pg.query`, `mysql2`, `Statement.executeQuery`, `SqlCommand`, `cursor.execute`, etc.
2. **Métodos *escape hatch* en ORMs**
   - Uso inseguro de `DB::raw`, `whereRaw`, `selectRaw`, `orderByRaw`, `havingRaw`, `sequelize.query`, `prisma.$queryRawUnsafe`, `prisma.$executeRawUnsafe`, `createNativeQuery`, `FromSqlRaw`, `.raw()`, `.extra()`, `text()`.
3. **Identificadores y cláusulas dinámicas no parametrizables**
   - Columnas de ordenamiento (`ORDER BY $sort $dir`), nombres de tabla/columna dinámicos, listas `IN ($ids)` armadas por texto o patrones `LIKE '%$q%'` sin lista blanca ni *bindings*.
   - Recuerda: el escape de valores o `prepared statements` **no** protegen nombres de columnas o tablas; requieren **lista blanca estricta (*allowlist*)**.
4. **SQL dinámico en procedimientos almacenados / SQLi de segundo orden**
   - Procedimientos almacenados (`EXEC(...)`, `EXECUTE IMMEDIATE`, `PREPARE stmt FROM @sql`) que concatenan parámetros recibidos desde la aplicación.
   - Datos guardados previamente (nombre de usuario, código de trámite, registro importado) que luego se interpolan sin parametrizar en reportes o procesos batch.

## Trazado Obligatorio `Source → Transform → Sink`

Para todo candidato encontrado en un *sink* SQL, **no lo reportes solo por coincidencia de regex**. Traza hacia atrás hasta su origen:

1. **Origen (*Source*):** ¿Proviene de `$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_SERVER['HTTP_*']`, `req.params`, `req.query`, `req.body`, headers, parámetros de ruta, archivos subidos o columnas modificables por otro usuario?
2. **Transformación (*Transform*):** ¿Existe un cast seguro obligatorio antes del sink (p. ej. `(int)`, `intval()`, `parseInt(..., 10)` con validación `Number.isInteger`, `Integer.parseInt`, `uuid.UUID()`), o una **lista blanca estricta** (`in_array($col, ALLOWED, true)`, `switch`/`Map`)?
3. **Calificación de Confianza:**
   - **Alta:** Sink con interpolación/concatenación confirmado + origen controlable por el usuario sin sanitización efectiva.
   - **Media:** Sink vulnerable confirmado, pero el origen pasa por funciones intermedias de validación cuya cobertura es ambigua (marcar para verificación).

## Filtro de Falsos Positivos

- **No marques** consultas que usan placeholders reales (`?`, `:param`, `$1`, `%s` como argumento separado de `execute(sql, params)`, `@p0`).
- **No marques** SQL construido únicamente con constantes del servidor o literales fijos sin entrada externa.
- **No marques** *tagged template literals* parametrizados del ORM (ej. ``prisma.$queryRaw`... ${val}` `` en Prisma o `FromSqlInterpolated($"...")` en EF Core), a diferencia de sus variantes `Unsafe`/`Raw`.
- **No marques** valores ya convertidos estrictamente a entero (`(int)$id`) usados en comparaciones numéricas (aunque conviene recomendar parametrización como mejora de código limpio, no como SQLi Crítico).

## Formato de Salida

Para cada hallazgo reporta:
- **ID, Título y CWE-89**
- **Severidad** (`Crítico` si no requiere auth o compromete toda la BD; `Alto` si requiere sesión válida o afecta alcance limitado) y **Confianza** (`Alta` / `Media`)
- **Ubicación (`Archivo:Línea`)**
- **Trazado `Source → Transform → Sink`** (indicando línea de entrada, pasos intermedios y línea del sink)
- **Fragmento vulnerable**
- **Remediación:** consulta parametrizada equivalente o lista blanca estricta para `ORDER BY`/identificadores.

## Registro en Bitácora (Solo en Ejecución Independiente)

Cuando esta skill se ejecute de forma independiente (sin ser invocada desde `dtic-security-audit`), registra al finalizar una entrada `"mode": "pillar-audit"` con `"pillars_executed": ["sqli"]` y sus conteos/brechas sanitizadas mediante [log_audit_run.py](../dtic-security-audit/scripts/log_audit_run.py).
