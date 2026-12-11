# Sistema de Auditoría de Seguridad DTIC – USFX

Suite modular de análisis estático y seguimiento institucional diseñada para auditar los **repositorios de código fuente** de los sistemas de la **DTIC – USFX**, medir el avance de correcciones a lo largo del tiempo y generar informes técnicos y ejecutivos en PDF.

---

## 1. ¿Qué hace este sistema? (Descripción Global)

Este proyecto funciona como un **auditor de seguridad automatizado y pasivo** para código fuente. No ataca servidores en producción ni modifica el código de los sistemas auditados: lee los repositorios localmente, identifica vulnerabilidades reales con evidencia exacta (`archivo:línea`) y registra estadísticas sanitizadas para mejorar continuamente.

### ¿Qué busca exactamente? (Los 3 pilares prioritarios DTIC)

1. **URLs y Recursos Expuestos (`dtic-audit-exposed-urls`)**
   - Rutas o endpoints sin inicio de sesión ni verificación de rol (por ejemplo, paneles administrativos o exportaciones masivas accesibles sin permiso).
   - Fallos de control de acceso por identificador (**IDOR**): pantallas donde un usuario autenticado puede ver o modificar datos de otro cambiando un `?id=` o `/123`.
   - Archivos sensibles o configuraciones inseguras dentro del repositorio: `.env`, respaldos `.sql`/`.bak`/`.zip`, `phpinfo()`, Swagger/Actuator/Debugbar expuestos, listado de directorios (`Options +Indexes`, `autoindex on`) o CORS abierto.
2. **SQL Injection (`dtic-audit-sqli`)**
   - Consultas SQL armadas concatenando o interpolando variables en drivers nativos (`mysqli`, `PDO`, `pg`, `mysql2`, `JDBC`, `SqlCommand`, `psycopg2`, `sqlite3`).
   - Métodos *raw* inseguros en ORMs (`DB::raw`, `whereRaw`, `sequelize.query`, `$queryRawUnsafe`, `FromSqlRaw`, `.raw()`, `text()`).
   - Cláusulas dinámicas que no admiten placeholders (`ORDER BY`, nombres de columna/tabla, listas `IN (...)`) y procedimientos almacenados con SQL dinámico.
   - Trazado obligatorio **Origen → Destino (*Source → Sink*)** para evitar falsos positivos en código que sí usa consultas preparadas.
3. **Validación de Datos de Entrada (`dtic-audit-input-validation`)**
   - Entradas confiando solo en validaciones HTML/JavaScript del navegador, sin validar tipo, formato, rango ni límites de paginación (`limit` / `per_page`) en el servidor.
   - **Mass Assignment / Over-posting:** pasar todo `$_POST`, `$request->all()` o `req.body` directo a modelos de base de datos permitiendo alterar roles o estados.
   - **Subida insegura de archivos y Path Traversal:** falta de lista blanca de extensiones, confiar en el `Content-Type` del navegador sin validar el tipo real, falta de límite de tamaño o guardar archivos dentro de carpetas web ejecutables, además de rutas manipulables con `../`.
   - Entradas sin sanitizar que llegan a *sinks* críticos: **XSS**, **Command Injection**, **Open Redirect** y **SSRF**.

### ¿Qué entregables produce?

- **Para desarrolladores:** informe técnico detallado por sistema en Markdown (`reports/<sistema>-<fecha>.md`) con evidencia, impacto y el código exacto corregido.
- **Para mejora continua:** bitácora automática y sanitizada (`audit-log/runs.jsonl` + `audit-log/DASHBOARD.md`) sin secretos, URLs ni código vulnerable.
- **Para Jefatura / Autoridades:** **reporte consolidado de avance institucional en PDF** (`./dtic-reporte-pdf`), con semáforo de riesgo, gráficos, tabla comparativa por sistema y tendencia de cierre.

---

## 2. ¿Cómo funciona de principio a fin?

Cada auditoría completa sigue un flujo fijo de **5 fases** (inspirado en las 3 skills de auditoría más utilizadas de `skills.sh`, analizadas en [vendor/skills-sh/ANALYSIS.md](./vendor/skills-sh/ANALYSIS.md)):

```text
  [ Repositorio del Sistema ]
              │
              ▼
  Fase 1: Reconocimiento obligatorio (dtic-repo-recon)
     └─► detect_stack.sh detecta lenguajes, frameworks, ORMs, rutas y configs web.
              │
              ▼
  Fase 2: Auditoría de los 3 pilares (cargando solo guías del stack detectado)
     ├─► URLs Expuestas        (dtic-audit-exposed-urls)
     ├─► SQL Injection         (dtic-audit-sqli)
     └─► Validación de Entrada (dtic-audit-input-validation)
              │
              ▼
  Fase 3: Verificación, deduplicación y filtro anti-falsos positivos
              │
              ├──► Fase 4: Informe técnico confidencial ─► reports/<sistema>-<fecha>.md (ignorado en Git)
              │
              └──► Fase 5: Bitácora automática sanitizada ─► audit-log/runs.jsonl + DASHBOARD.md
                                                                    │
                                                                    ▼
                                                    [ ./dtic-reporte-pdf ] ─► PDF Ejecutivo A4
```

> **Garantía de seguridad y confidencialidad:**
> - **100% pasivo:** solo lee código fuente local; nunca envía peticiones ni pruebas contra servidores en vivo.
> - **Separación estricta:** los detalles explotables viven en `reports/` (bloqueado por [`.gitignore`](./.gitignore)), mientras que `audit-log/runs.jsonl` valida y rechaza automáticamente cualquier URL, IP, contraseña, token o bloque de código antes de guardar.

---

## 3. Instrucciones de Uso Paso a Paso

### Escenario 1: Auditar un sistema completo

**Opción A — Directo desde este workspace (`audit-dtic`)**
1. Ten clonado el repositorio del sistema en tu máquina (por ejemplo `/home/jesulim/proyectos/siga-kardex`).
2. Pide al agente en el chat:
   > *"Ejecuta `dtic-security-audit` sobre el repositorio `/home/jesulim/proyectos/siga-kardex` usando el alias `siga-kardex` y guarda el informe técnico en `reports/`."*
3. El sistema ejecutará automáticamente el reconocimiento de stack, auditará los 3 pilares, generará `reports/siga-kardex-YYYY-MM-DD.md` y registrará la corrida en `audit-log/runs.jsonl`.

**Opción B — Trabajando dentro de la carpeta del otro repositorio**
1. Copia las skills DTIC al repositorio objetivo:
   ```bash
   mkdir -p /ruta/al/sistema/.agents/skills
   cp -r /home/jesulim/audit-dtic/.agents/skills/dtic-* /ruta/al/sistema/.agents/skills/
   ```
2. Exporta la variable `DTIC_AUDIT_HOME` para que todas las auditorías sigan alimentando la misma bitácora central:
   ```bash
   export DTIC_AUDIT_HOME=/home/jesulim/audit-dtic
   ```
3. Abre ese repositorio con tu agente y pide:
   > *"Ejecuta `dtic-security-audit` sobre este repositorio con el alias `<nombre-sistema>`."*

---

### Escenario 2: Auditar solo un vector específico

Si solo necesitas revisar un punto concreto en un sistema (por ejemplo, revisar únicamente inyecciones SQL):
- Solo URLs expuestas / IDOR: *"Ejecuta `dtic-audit-exposed-urls` sobre `/ruta/al/sistema`."*
- Solo SQL Injection: *"Ejecuta `dtic-audit-sqli` sobre `/ruta/al/sistema`."*
- Solo validación de entrada / subida de archivos: *"Ejecuta `dtic-audit-input-validation` sobre `/ruta/al/sistema`."*

*(Nota: si no existe un perfil previo del repositorio, cualquiera de las 3 skills ejecutará primero `dtic-repo-recon` automáticamente).*

---

### Escenario 3: Solo identificar qué tecnologías usa un repositorio

Puedes correr el script de reconocimiento directamente desde la terminal sin usar el agente:

```bash
bash .agents/skills/dtic-repo-recon/scripts/detect_stack.sh /ruta/al/repositorio
```

Imprime en segundos un **Perfil del Repositorio** con lenguajes, frameworks, drivers/ORMs, archivos de rutas, middlewares de autenticación/validación, configuraciones web y alertas de archivos sensibles (`.env`, `.sql`, `.bak`).

---

### Escenario 4: Generar el Reporte Consolidado Institucional en PDF

Cuando necesites entregar un informe ejecutivo de avance a Jefatura DTIC o autoridades (basado en todas las auditorías registradas en `audit-log/runs.jsonl`), ejecuta **un solo comando** desde la raíz de `audit-dtic`:

```bash
./dtic-reporte-pdf
```

El archivo PDF se guarda automáticamente en:
`reports/informe-avance-institucional-dtic-YYYY-MM-DD.pdf`

**Opciones útiles de filtrado:**
```bash
# Filtrar por rango de fechas y agregar subtítulo en la portada
./dtic-reporte-pdf --since 2026-12-01 --until 2026-12-31 --subtitle "Corte Ejecutivo Diciembre"

# Filtrar uno o varios sistemas específicos y elegir ruta de salida
./dtic-reporte-pdf --system siga-kardex,portal-docente -o reports/corte-prioritarios.pdf
```

También puedes pedirlo directamente en el chat:
> *"Genera el reporte consolidado institucional en PDF."* (activa [`dtic-institutional-report`](./.agents/skills/dtic-institutional-report/SKILL.md)).

---

### Escenario 5: Medir avances (Antes vs. Después) y mejorar el sistema

1. **Re-auditoría tras corregir vulnerabilidades:**
   Cuando el equipo de desarrollo corrija los hallazgos de un sistema, vuelve a ejecutar `dtic-security-audit` usando **exactamente el mismo `system_alias`** (ej. `siga-kardex`).
   - El reporte PDF tomará el **estado vigente más reciente** (sin duplicar conteos históricos) y calculará automáticamente la tendencia (por ejemplo: `-4 cerrados`).
2. **Evolución por lotes de las skills (`dtic-skill-evolve`):**
   Cada 5 o 10 sistemas auditados, consulta los candidatos acumulados desde terminal o pide al agente que ejecute `dtic-skill-evolve`:
   ```bash
   python3 .agents/skills/dtic-security-audit/scripts/log_audit_run.py candidates
   ```
   O en el chat:
   > *"Ejecuta `dtic-skill-evolve` para revisar la bitácora y proponer mejoras."*
   
   El sistema agrupará tecnologías no detectadas (`unmatched_tech`), falsos positivos repetidos y brechas (`skill_gaps`), y **te mostrará los cambios propuestos para tu aprobación** antes de modificar `detect_stack.sh` o `references/`.

---

## 4. Mapa de Carpetas del Proyecto

```text
audit-dtic/
├── dtic-reporte-pdf                 # Comando directo para generar el PDF consolidado institucional
├── README.md                        # Esta guía global y manual de uso
├── .gitignore                       # Protege reports/*.md, *.pdf y *.json para no filtrarlos en Git
├── reports/                         # Informes confidenciales por sistema y PDFs generados (uso interno)
├── audit-log/                       # Bitácora sanitizada y tablero estadístico
│   ├── SCHEMA.md                    # Esquema JSON y reglas de sanitización
│   ├── runs.jsonl                   # Historial append-only (1 línea JSON por auditoría)
│   └── DASHBOARD.md                 # Tablero institucional regenerado automáticamente
├── .agents/skills/                  # Las 7 skills modulares de la suite DTIC
│   ├── dtic-security-audit/         # Orquestador + plantilla de informe + log_audit_run.py
│   ├── dtic-repo-recon/             # Paso 1 obligatorio + detect_stack.sh
│   ├── dtic-audit-exposed-urls/     # Pilar 1: URLs expuestas, auth/rol, IDOR, archivos, configs web
│   ├── dtic-audit-sqli/             # Pilar 2: SQL Injection + filtro Source -> Sink
│   ├── dtic-audit-input-validation/ # Pilar 3: Validación, Mass Assignment, subidas, Path Traversal, sinks
│   ├── dtic-skill-evolve/           # Mejora controlada por lotes desde la bitácora
│   └── dtic-institutional-report/   # Generación de PDF institucional (Pycairo + PangoCairo)
├── vendor/skills-sh/                # Copias aisladas de las 3 skills top de skills.sh + ANALYSIS.md
└── tests/                           # Fixtures defensivos de prueba y SAMPLE_AUDIT_REPORT.md
```

---

## 5. Catálogo de Skills y Stacks Soportados

### Las 7 Skills de la Suite DTIC

| Skill | Propósito | Archivo |
|---|---|---|
| `dtic-repo-recon` | Paso 1 obligatorio: perfila el stack y superficie de rutas antes de auditar. | [SKILL.md](./.agents/skills/dtic-repo-recon/SKILL.md) |
| `dtic-audit-exposed-urls` | Pilar 1: rutas sin auth/rol, IDOR, archivos sensibles y configs web. | [SKILL.md](./.agents/skills/dtic-audit-exposed-urls/SKILL.md) |
| `dtic-audit-sqli` | Pilar 2: SQLi en drivers nativos, ORMs y cláusulas dinámicas. | [SKILL.md](./.agents/skills/dtic-audit-sqli/SKILL.md) |
| `dtic-audit-input-validation` | Pilar 3: validación servidor, Mass Assignment, subidas y sinks críticos. | [SKILL.md](./.agents/skills/dtic-audit-input-validation/SKILL.md) |
| `dtic-security-audit` | Orquestador de las 5 fases: auditoría completa + reporte + bitácora. | [SKILL.md](./.agents/skills/dtic-security-audit/SKILL.md) |
| `dtic-skill-evolve` | Evolución controlada de reglas y scripts tras acumular auditorías. | [SKILL.md](./.agents/skills/dtic-skill-evolve/SKILL.md) |
| `dtic-institutional-report` | Exportación del avance institucional consolidado en PDF A4. | [SKILL.md](./.agents/skills/dtic-institutional-report/SKILL.md) |

### Tecnologías soportadas en `references/` (Carga Progresiva)

Cada skill carga únicamente las guías del stack detectado en el paso 1:
- **PHP:** PHP nativo/legado, PDO, `mysqli`, Laravel, CodeIgniter, Symfony (`php.md`).
- **Node.js / JS / TS:** Express, NestJS, Next.js, Fastify, Sequelize, Prisma, TypeORM, Knex, `pg`, `mysql2` (`node.md`).
- **Java y .NET:** Spring Boot, Jakarta EE, JDBC, JPA, MyBatis, ASP.NET Core/MVC, ADO.NET, Entity Framework, Dapper (`java-dotnet.md`).
- **Python:** Django, DRF, Flask, FastAPI, SQLAlchemy, `psycopg2`, `sqlite3` (`python.md`).
- **Servidores Web e Infraestructura:** `.htaccess` / Apache, Nginx, IIS (`web.config`), Docker / `docker-compose` (`webservers-config.md`).

---

## 6. Base Metodológica y Roadmap

- **Base metodológica:** las copias auditadas de las 3 skills más instaladas de `skills.sh` (`cloudflare/security-audit-skill`, `addyosmani/agent-skills`, `getsentry/skills`) y el análisis de qué patrones se adoptaron se encuentran en [`vendor/skills-sh/ANALYSIS.md`](./vendor/skills-sh/ANALYSIS.md).
- **Próximas fases previstas:**
  - **Fase 2 (Más cobertura estática):** detección de secretos (`gitleaks`), dependencias vulnerables (`osv-scanner` / `trivy`) e indicadores de compromiso post-incidente (webshells y persistencia).
  - **Fase 3 (Verificación dinámica controlada):** pruebas DAST no destructivas sobre entornos de *staging* / pruebas.
  - **Fase 4 (CI/CD):** integración automática en pipelines internos de la DTIC.
