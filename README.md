# 🛡️ Suite de Auditoría de Seguridad DTIC – USFX

> **Auditoría estática de código fuente, bitácora institucional sanitizada y reportes ejecutivos en PDF A4 para los sistemas de la DTIC – USFX.**

[![DTIC USFX](https://img.shields.io/badge/Institución-DTIC%20USFX-991B1B?style=for-the-badge)](./README.md)
[![Modo](https://img.shields.io/badge/Análisis-100%25%20Pasivo-15803D?style=for-the-badge)](#que-es)
[![Skills](https://img.shields.io/badge/Skills%20Modulares-8%20Especializadas-1D4ED8?style=for-the-badge)](#catalogo)
[![Reportes](https://img.shields.io/badge/Salidas-MD%20%2B%20PDF%20A4-D97706?style=for-the-badge)](#guia-de-uso)
[![Agentes](https://img.shields.io/badge/Compatible-Antigravity%20%7C%20Claude%20%7C%20Cursor%20%7C%20Codex-334155?style=for-the-badge)](#instalacion)

---

## 📑 Índice

1. [🎯 ¿Qué es y qué hace este sistema?](#que-es)
2. [📦 Cómo instalar las skills](#instalacion)
3. [⚡ Inicio rápido en 3 pasos](#inicio-rapido)
4. [🧠 Cómo funciona por dentro (Diagrama)](#como-funciona)
5. [🛠️ Guía de uso paso a paso](#guia-de-uso)
6. [🤝 Trabajo en equipo: envío de telemetría por Pull Request](#trabajo-en-equipo)
7. [🧩 Catálogo de las 8 skills y tecnologías soportadas](#catalogo)
8. [🗂️ Estructura de carpetas y confidencialidad](#estructura)
9. [🗺️ Base metodológica y roadmap](#roadmap)

---

<a id="que-es"></a>
## 🎯 1. ¿Qué es y qué hace este sistema?

Este proyecto convierte a tu agente de código en un **auditor de seguridad estandarizado** para los repositorios de la **DTIC – USFX**. Revisa el código fuente en tu equipo, detecta fallos reales con su ubicación exacta (`archivo:línea`) y genera tanto informes técnicos para desarrolladores como reportes ejecutivos consolidados en PDF para Jefatura.

> [!IMPORTANT]
> **Análisis 100% pasivo y seguro:** el sistema **nunca** ataca ni sondea servidores en producción, **no** ejecuta código del proyecto auditado y **no** modifica tus repositorios. Todo ocurre leyendo archivos locales de forma controlada.

### Los 3 vectores prioritarios que audita

| Vector | Qué revisa | Ejemplos concretos que detecta |
|---|---|---|
| 🔴 **URLs y Recursos Expuestos** | Rutas públicas indebidas, permisos faltantes, carpetas de fotos/documentación, errores internos y archivos sensibles | Endpoints `/admin/*` sin sesión o rol, **IDOR** / políticas RLS (`?id_estudiante=123` sin verificar dueño), **carpetas de fotografías y documentación** (`fotos/`, `documentos/`, `uploads/`, `adjuntos/`) expuestas en `webroot` o con nombres predecibles (CI/RU/ID), archivos `.env`, dumps `.sql`/`.bak`/`.zip` en `public/`, fuga de stack traces/errores SQL, `Options +Indexes` en `.htaccess`, `autoindex on` en Nginx, Swagger/Actuator y redirección HTTPS/HSTS. |
| 🟠 **SQL Injection (SQLi)** | Consultas dinámicas manipulables por el usuario | Concatenación en `mysqli_query`, `PDO::query`, `JDBC`, `SqlCommand`; escapes inseguros de ORM (`DB::raw`, `whereRaw`, `sequelize.query`, `$queryRawUnsafe`, `FromSqlRaw`, `.raw()`); cláusulas `ORDER BY` o `IN (...)` sin lista blanca. |
| 🟡 **Validación de Datos de Entrada** | Datos externos sin control estricto en el servidor | Validación solo en HTML/JS, recálculo de montos/aranceles/notas en servidor, paginación y tamaño de payload sin límite, falta de *rate limiting* en `/login`, **Mass Assignment** (`$request->all()`, `req.body` directo a ORM), subida de archivos sin tipo MIME real ni límite, **Path Traversal** (`../`), XSS (incluyendo URLs `javascript:`), Command Injection, Open Redirect y SSRF. |

### Los 3 entregables del sistema

- 📝 **Informe técnico confidencial (`reports/<sistema>-<fecha>.md`):** para el equipo de desarrollo, con flujo `Origen → Destino`, fragmento vulnerable (sin exponer nunca valores reales de secretos), impacto, código corregido y **checklist de verificación post-corrección**.
- 📊 **Telemetría institucional sanitizada (`audit-log/runs/*.json` y `DASHBOARD.md`):** 1 archivo JSON único por auditoría (sin secretos ni código sensible y sin conflictos de merge) para consolidar hallazgos por Pull Request y evolucionar la suite.
- 📄 **Reporte consolidado de avance en PDF (`./dtic-reporte-pdf`):** documento ejecutivo A4 con semáforo de riesgo, gráficos vectoriales, tabla comparativa por sistema (Antes vs. Después) y plan de acción.

---

<a id="instalacion"></a>
## 📦 2. Cómo instalar las skills

Elige la forma de instalación según cómo vayas a trabajar:

### Opción A — Instalar con `npx skills` desde GitHub *(Recomendado para usar en otros proyectos)*

Compatible con **Antigravity, Claude Code, Cursor, Codex, GitHub Copilot y Windsurf**:

```bash
# 1. Instalar todas las skills DTIC en el proyecto actual (.agents/skills/)
npx skills add https://github.com/jesulim/audit-dtic

# 2. O instalarlas de forma global en tu máquina (disponibles en cualquier carpeta)
npx skills add https://github.com/jesulim/audit-dtic -g

# 3. O instalar únicamente el orquestador principal
npx skills add https://github.com/jesulim/audit-dtic --skill dtic-security-audit
```

### Opción B — Clonar la suite completa *(Recomendado para centralizar bitácora y generar PDF)*

Si vas a auditar varios sistemas de la DTIC y emitir reportes consolidados en PDF desde un centro único:

```bash
git clone https://github.com/jesulim/audit-dtic.git
cd audit-dtic
```

**Requisitos del sistema (Windows PowerShell/Laragon/XAMPP, Linux y macOS):**
- **Básicos:** `python3` / `python` (biblioteca estándar) y `git`. En Linux/macOS también incluye `bash`.
- **Opcionales para mayor velocidad:** `ripgrep` (`rg`) y `semgrep` (si no están instalados, la suite usa búsqueda nativa en Python/`grep` automáticamente).
- **Para generar el PDF (`./dtic-reporte-pdf`):** `pycairo` y `PangoCairo` (`python-cairo` y `python-gobject` en Arch/Manjaro, o `python3-cairo` y `python3-gi` en Ubuntu/Debian) junto con fuentes `Noto Sans` o `Liberation Sans`.

### Opción C — Instalación manual / offline *(Sin acceso a internet)*

Si necesitas llevar las skills a un repositorio en una red aislada:

```bash
mkdir -p /ruta/al/sistema/.agents/skills
cp -r /ruta/a/audit-dtic/.agents/skills/dtic-* /ruta/al/sistema/.agents/skills/
```

> [!TIP]
> **Centraliza toda la telemetría en un solo lugar:** cuando ejecutes las skills copiadas dentro de otros repositorios, define la variable de entorno `export DTIC_AUDIT_HOME=/ruta/a/audit-dtic`. Así todas las auditorías seguirán alimentando el mismo `audit-log/runs/` para tu PDF consolidado.

---

<a id="inicio-rapido"></a>
## ⚡ 3. Inicio rápido en 1 minuto (para cualquier desarrollador DTIC)

### ⏱️ Guía rápida lista para compartir con el equipo
1. **Instala las skills en tu proyecto** (Windows PowerShell, Linux o macOS):
   ```bash
   npx skills add https://github.com/jesulim/audit-dtic
   ```
2. **Pide la auditoría a tu agente de IA:**
   > *"Ejecuta `dtic-security-audit` sobre este proyecto."*
   - Recibirás un **informe breve directo en el chat** (con semáforo de riesgo, **Top 3 prioridades para hoy** y tabla de hallazgos) y el informe completo en `reports/`.
   - El agente te preguntará si quieres que arme un **plan paso a paso de correcciones** y lo ejecute previa tu aprobación.
3. **Envía tu telemetría sanitizada a la DTIC:**
   - Copia y ejecuta el **único comando exacto** que te mostrará el agente al final de la respuesta para subir tu `.json` como Pull Request al repositorio privado `dtic-audit-telemetry`.

*(Para líderes / mantenedores: tras integrar los PRs en `dtic-audit-telemetry`, genera el PDF ejecutivo con `./dtic-reporte-pdf --log-dir /ruta/dtic-audit-telemetry/audit-log`.)*

---

<a id="como-funciona"></a>
## 🧠 4. Cómo funciona por dentro

Toda auditoría completa pasa primero por **reconocimiento determinista** (`detect_stack.py`) y carga únicamente las guías del stack detectado para ahorrar contexto y evitar ruido:

```mermaid
flowchart TD
    R["Repositorio del Sistema"] --> F1["Fase 1: dtic-repo-recon · detect_stack.py"]
    F1 --> F2A["Pilar 1: URLs Expuestas"]
    F1 --> F2B["Pilar 2: SQL Injection"]
    F1 --> F2C["Pilar 3: Validación de Entrada"]
    F2A --> F3["Fase 3: Verificación Source -> Sink y Anti-Falsos Positivos"]
    F2B --> F3
    F2C --> F3
    F3 --> F4["Fase 4: Informe Confidencial · reports/sistema-fecha.md"]
    F3 --> F5["Fase 5: Telemetría Sanitizada · audit-log/runs/*.json"]
    F5 --> PR["./dtic-enviar-pr · Pull Request al Repo Privado DTIC"]
    PR --> PDF["./dtic-reporte-pdf · Informe Consolidado PDF A4"]
    PR --> EVO["dtic-skill-evolve · Mejora Continua por Lotes"]

    classDef dark fill:#0F172A,stroke:#991B1B,color:#FFFFFF,stroke-width:2px;
    classDef blue fill:#EFF6FF,stroke:#1D4ED8,color:#1E3A8A,stroke-width:1.5px;
    classDef red fill:#FEF2F2,stroke:#B91C1C,color:#7F1D1D,stroke-width:1.5px;
    classDef green fill:#F0FDF4,stroke:#15803D,color:#14532D,stroke-width:1.5px;
    classDef amber fill:#FFFBEB,stroke:#D97706,color:#78350F,stroke-width:1.5px;

    class R,F1 dark;
    class F2A,F2B,F2C blue;
    class F3 amber;
    class F4 red;
    class F5,PR,PDF,EVO green;
```

---

<a id="guia-de-uso"></a>
## 🛠️ 5. Guía de uso paso a paso

### 5.1 Auditar un sistema completo (`dtic-security-audit`)
Pide al agente desde la raíz de `audit-dtic` (o dentro del proyecto destino si ya instalaste las skills):

> *"Ejecuta `dtic-security-audit` sobre `/home/usuario/proyectos/sistema-academico` usando el alias `sistema-academico` y guarda el reporte en `reports/sistema-academico-2026-12-11.md`."*

### 5.2 Auditar solo un pilar específico
- **Solo URLs expuestas / IDOR:** *"Ejecuta `dtic-audit-exposed-urls` sobre `/ruta/al/sistema`."*
- **Solo SQL Injection:** *"Ejecuta `dtic-audit-sqli` sobre `/ruta/al/sistema`."*
- **Solo validación de entrada y archivos:** *"Ejecuta `dtic-audit-input-validation` sobre `/ruta/al/sistema`."*

### 5.3 Radiografía rápida de tecnologías (solo terminal)
Si solo quieres inventariar lenguajes, frameworks, drivers SQL, rutas y archivos sensibles en segundos (funciona en **Windows PowerShell, Linux y macOS**):

```bash
python3 .agents/skills/dtic-repo-recon/scripts/detect_stack.py /ruta/al/repositorio
# (en Windows usa `python`, y en Linux/macOS también puedes usar `bash .../detect_stack.sh`)
```

### 5.4 Generar el Reporte Consolidado Institucional en PDF (`./dtic-reporte-pdf`)

```bash
./dtic-reporte-pdf
```

Genera automáticamente `reports/informe-avance-institucional-dtic-YYYY-MM-DD.pdf` en formato A4. También puedes pedirlo en el chat (*"Genera el reporte consolidado institucional en PDF"*).

<details>
<summary><b>Ver filtros opcionales de <code>./dtic-reporte-pdf</code> (fechas, sistemas, subtítulo y salida)</b></summary>

| Opción | Descripción | Ejemplo |
|---|---|---|
| `-o`, `--output` | Ruta personalizada del PDF | `./dtic-reporte-pdf -o reports/corte-diciembre.pdf` |
| `--since` | Incluir corridas desde `YYYY-MM-DD` | `./dtic-reporte-pdf --since 2026-12-01` |
| `--until` | Incluir corridas hasta `YYYY-MM-DD` | `./dtic-reporte-pdf --until 2026-12-31` |
| `--system` | Filtrar uno o varios `system_alias` | `./dtic-reporte-pdf --system siga-kardex,portal-docente` |
| `--subtitle` | Subtítulo de corte en la portada | `./dtic-reporte-pdf --subtitle "Corte Ejecutivo Q4"` |
| `--log-dir` | Directorio explícito de bitácora | `./dtic-reporte-pdf --log-dir /ruta/audit-log` |

</details>

### 5.5 Re-auditorías (Antes vs. Después) y mejora continua (`dtic-skill-evolve`)

- **Para medir avances en un sistema corregido:** vuelve a ejecutar `dtic-security-audit` con **exactamente el mismo `system_alias`**. El PDF consolidado toma automáticamente la última auditoría vigente (sin duplicar conteos) y calcula la tendencia (`-4 cerrados`, `Sin cambio`, etc.).
- **Para mejorar la suite con patrones propios de la DTIC:** cada 5–10 sistemas auditados ejecuta:
  ```bash
  python3 .agents/skills/dtic-security-audit/scripts/log_audit_run.py candidates
  ```
  O pide al agente: *"Ejecuta `dtic-skill-evolve` para revisar la bitácora y proponer mejoras."* El agente propondrá parches sobre `detect_stack.py` y `references/` **esperando tu aprobación explícita** antes de aplicar cambios.

### 5.6 Documentación básica del sistema en PDF (`dtic-system-docs` — independiente / bajo demanda)
Esta skill **no forma parte del flujo automático** de `dtic-security-audit` ni altera la telemetría de `audit-log/runs/`. Se invoca **únicamente** cuando necesites generar la documentación técnica básica / ficha de información de un sistema (stack, arquitectura, módulos, modelo de datos, variables de entorno e instalación local) en **formato PDF A4** (junto con su fuente Markdown editable):

> *"Usa `dtic-system-docs` para generar la documentación básica de este sistema en PDF (`docs/DOCUMENTACION_SISTEMA.pdf`)."*

También puedes convertir cualquier documento Markdown del sistema a PDF A4 desde la terminal (funciona en **Linux/macOS** con motor vectorial Cairo y en **Windows** con generador PDF en Python puro sin dependencias externas):

```bash
# Desde cualquier proyecto (Windows PowerShell usa `python`, Linux/macOS usa `python3`):
python3 .agents/skills/dtic-system-docs/scripts/render_system_doc_pdf.py docs/DOCUMENTACION_SISTEMA.md -o docs/DOCUMENTACION_SISTEMA.pdf

# O desde la raíz de audit-dtic (Linux/macOS):
./dtic-doc-pdf docs/DOCUMENTACION_SISTEMA.md -o docs/DOCUMENTACION_SISTEMA.pdf
```

*(Nunca copia contraseñas ni secretos reales desde `.env` o archivos de configuración).*

---

<a id="trabajo-en-equipo"></a>
## 🤝 6. Trabajo en equipo: envío de telemetría por Pull Request

Cuando cada integrante de la DTIC instala las skills en su propio proyecto, cada auditoría genera **un archivo JSON individual y único** en `audit-log/runs/<fecha>_<alias>_<id>.json`. Esto permite que varias personas envíen sus registros al mismo tiempo mediante **Pull Requests con cero conflictos de merge**.

> [!CAUTION]
> **Separación herramienta vs. datos institucionales:** las skills viven en `audit-dtic`, mientras que los Pull Requests de telemetría de sistemas reales de la USFX están vinculados por defecto al repositorio **PRIVADO** `https://github.com/jesulim/dtic-audit-telemetry.git`. El comando `./dtic-enviar-pr` bloquea por seguridad cualquier intento de subir telemetría hacia `audit-dtic`.

### Flujo para cada desarrollador (después de auditar su sistema)

Al terminar `dtic-security-audit`, el agente te mostrará el resumen de hallazgos directo en el chat, guardará el informe completo en `reports/` y generará un `.json` sanitizado listo para enviarse por Pull Request a `https://github.com/jesulim/dtic-audit-telemetry.git`:

```bash
# Desde cualquier proyecto (Windows PowerShell/CMD, Linux o macOS) donde instalaste vía `npx skills add`:
python .agents/skills/dtic-security-audit/scripts/submit_telemetry_pr.py

# O desde la raíz de audit-dtic (Linux/macOS):
./dtic-enviar-pr

# Modo vista previa (valida y muestra los pasos sin clonar ni hacer push):
python .agents/skills/dtic-security-audit/scripts/submit_telemetry_pr.py --dry-run
```

> [!WARNING]
> **Higiene Git en tu proyecto auditado:** cuando corres la auditoría dentro del repositorio de un sistema real (por ejemplo `sunivertramites`), **no subas** las carpetas locales `reports/` ni `audit-log/` al Git de ese proyecto (agrégalas a su `.gitignore` o bórralas después de enviar tu PR de telemetría).

*(Si ya tienes clonado localmente `dtic-audit-telemetry`, puedes reutilizarlo con `--repo /ruta/a/dtic-audit-telemetry` o `export DTIC_TELEMETRY_REPO=/ruta/a/dtic-audit-telemetry`; si usas SSH en GitHub, configura `export DTIC_TELEMETRY_REMOTE=git@github.com:jesulim/dtic-audit-telemetry.git`).*

### Flujo para el responsable / mantenedor de la suite

1. **Inicialización única de `dtic-audit-telemetry`** *(solo la primera vez si el repo está vacío)*:
   ```bash
   mkdir dtic-audit-telemetry && cd dtic-audit-telemetry
   echo "# dtic-audit-telemetry" > README.md && mkdir -p audit-log/runs && touch audit-log/runs/.gitkeep
   git init && git branch -M main && git add . && git commit -m "first commit"
   git remote add origin https://github.com/jesulim/dtic-audit-telemetry.git
   git push -u origin main
   ```
2. **Validar e integrar PRs:** revisa cada Pull Request en `dtic-audit-telemetry` (puedes validar toda la carpeta con `python3 .agents/skills/dtic-security-audit/scripts/log_audit_run.py validate /ruta/dtic-audit-telemetry/audit-log/runs/`) y haz *merge*.
3. **Consolidar tablero y PDF institucional:**
   ```bash
   git -C /ruta/dtic-audit-telemetry pull origin main
   python3 .agents/skills/dtic-security-audit/scripts/log_audit_run.py dashboard --log-dir /ruta/dtic-audit-telemetry/audit-log
   ./dtic-reporte-pdf --log-dir /ruta/dtic-audit-telemetry/audit-log
   ```
4. **Evolucionar la herramienta (`v1.1`, `v1.2`...):** ejecuta `dtic-skill-evolve` sobre la telemetría acumulada para actualizar `detect_stack.sh` y `references/` en `audit-dtic`. Luego cada compañero actualiza sus skills en 1 comando:
   ```bash
   npx skills update
   ```

---

<a id="catalogo"></a>
## 🧩 7. Catálogo de las 8 skills y tecnologías soportadas

| Skill | Rol en la suite | Definición |
|---|---|---|
| `dtic-repo-recon` | 🔵 **Paso 1 obligatorio:** detecta stack, rutas, ORMs y archivos sensibles. | [`SKILL.md`](./.agents/skills/dtic-repo-recon/SKILL.md) |
| `dtic-audit-exposed-urls` | 🔴 **Pilar 1:** URLs sin auth/rol, IDOR, backups `.sql`/`.env` y configs web. | [`SKILL.md`](./.agents/skills/dtic-audit-exposed-urls/SKILL.md) |
| `dtic-audit-sqli` | 🟠 **Pilar 2:** SQLi en drivers nativos, ORMs y cláusulas dinámicas. | [`SKILL.md`](./.agents/skills/dtic-audit-sqli/SKILL.md) |
| `dtic-audit-input-validation` | 🟡 **Pilar 3:** validación en servidor, Mass Assignment, subidas y sinks. | [`SKILL.md`](./.agents/skills/dtic-audit-input-validation/SKILL.md) |
| `dtic-security-audit` | 🛡️ **Orquestador:** ejecuta las 5 fases (auditoría + reporte + telemetría). | [`SKILL.md`](./.agents/skills/dtic-security-audit/SKILL.md) |
| `dtic-skill-evolve` | 🧬 **Evolución:** calibra `detect_stack.py` y `references/` desde la telemetría. | [`SKILL.md`](./.agents/skills/dtic-skill-evolve/SKILL.md) |
| `dtic-institutional-report` | 📄 **Exportador PDF:** genera el informe ejecutivo consolidado en PDF A4. | [`SKILL.md`](./.agents/skills/dtic-institutional-report/SKILL.md) |
| `dtic-system-docs` | 📘 **Independiente (bajo demanda):** genera documentación básica del sistema en **PDF A4** + Markdown (fuera del flujo de auditoría). | [`SKILL.md`](./.agents/skills/dtic-system-docs/SKILL.md) |

**Stacks soportados mediante carga progresiva (`references/`):**
- **PHP:** PHP nativo/legado, `PDO`, `mysqli`, Laravel, CodeIgniter, Symfony (`php.md`).
- **Node.js / JS / TS:** Express, NestJS, Next.js, Fastify, Sequelize, Prisma, TypeORM, Knex, `pg`, `mysql2` (`node.md`).
- **Java y .NET:** Spring Boot, Jakarta EE, JDBC, JPA, MyBatis, ASP.NET Core/MVC, ADO.NET, Entity Framework, Dapper (`java-dotnet.md`).
- **Python:** Django, DRF, Flask, FastAPI, SQLAlchemy, `psycopg2`, `sqlite3` (`python.md`).
- **Infraestructura web:** `.htaccess` / Apache, Nginx, IIS (`web.config`), Docker / `docker-compose` (`webservers-config.md`).

---

<a id="estructura"></a>
## 🗂️ 8. Estructura de carpetas y confidencialidad

```text
audit-dtic/
├── dtic-reporte-pdf                 # Ejecutable CLI para generar el PDF consolidado institucional
├── dtic-doc-pdf                     # Ejecutable CLI para convertir la documentación del sistema a PDF A4
├── dtic-enviar-pr                   # Ejecutable CLI para validar y enviar PR con tu telemetría JSON
├── README.md                        # Guía principal y manual de uso
├── .gitignore                       # Bloquea reports/*.md, *.pdf y *.json en Git
├── reports/                         # Reportes técnicos por sistema y PDFs generados (confidencial)
├── audit-log/                       # Telemetría sanitizada y tablero estadístico
│   ├── SCHEMA.md                    # Esquema JSON, flujo de PR y reglas de sanitización
│   ├── runs/                        # 1 archivo JSON único por auditoría (cero conflictos de merge)
│   └── DASHBOARD.md                 # Tablero actualizado automáticamente
├── .agents/skills/                  # Las 8 skills modulares dtic-* (7 de flujo/reporte + 1 independiente de documentación)
├── vendor/skills-sh/                # Referencia aislada de las 3 skills top de skills.sh + ANALYSIS.md
└── tests/                           # Fixtures defensivos de prueba y SAMPLE_AUDIT_REPORT.md
```

> [!WARNING]
> **Regla de confidencialidad:** nunca subas a Git los archivos dentro de `reports/`. El archivo [`.gitignore`](./.gitignore) los excluye automáticamente, y [`log_audit_run.py`](./.agents/skills/dtic-security-audit/scripts/log_audit_run.py) rechaza con error cualquier intento de guardar URLs, IPs, contraseñas, tokens o bloques de código en `audit-log/runs/*.json`.

---

<a id="roadmap"></a>
## 🗺️ 9. Base metodológica y roadmap

- **Base metodológica:** las copias auditadas de las 3 skills más instaladas en `skills.sh` (`cloudflare/security-audit-skill`, `addyosmani/agent-skills`, `getsentry/skills`) y su análisis comparativo están documentados en [`vendor/skills-sh/ANALYSIS.md`](./vendor/skills-sh/ANALYSIS.md); la skill independiente `dtic-system-docs` adopta prácticas de documentación técnica y arquitectura de [`github/awesome-copilot`](https://github.com/github/awesome-copilot) (`create-readme`, `architecture-blueprint-generator` y `documentation-writer`).
- **Próximas fases previstas:**
  - [ ] **Fase 2 — Más cobertura estática:** nuevas skills dedicadas `dtic-audit-auth-sessions` (hashes de contraseñas `bcrypt`/`argon2` vs `md5`/`sha1`, cookies `HttpOnly`/`Secure`/`SameSite`, CSRF), `dtic-audit-secrets` (`.env` en `.gitignore`, claves en frontend `VITE_*`/`NEXT_PUBLIC_*`, historial Git con `gitleaks`), `dtic-audit-dependencies` (`composer audit`, `npm audit`, `pip-audit`, `osv-scanner`) e indicadores de compromiso post-incidente (webshells y persistencia).
  - [ ] **Fase 3 — Verificación dinámica controlada:** pruebas DAST no destructivas sobre entornos de *staging* / pruebas.
  - [ ] **Fase 4 — Automatización CI/CD:** integración en pipelines internos de la DTIC.
