---
name: dtic-system-docs
description: >-
  Genera documentación técnica básica e información general de un sistema en formato PDF A4 (con fuente Markdown editable)
  a partir de su repositorio de código fuente (ficha técnica, stack, arquitectura, módulos, base de datos, variables de entorno e instalación local).
  Es una skill independiente y NO forma parte del flujo automático de auditoría de seguridad (dtic-security-audit);
  úsala únicamente cuando el usuario pida explícitamente documentar un sistema, crear su ficha técnica o generar su documentación básica en PDF.
---

# DTIC System Docs — Documentación Básica del Sistema (Bajo Demanda)

Skill **independiente** (fuera del flujo de `dtic-security-audit` y sin escribir en `audit-log/runs/`) diseñada para generar documentación técnica clara, precisa y estandarizada de cualquier sistema de la **DTIC – USFX** a partir de su código fuente.

Inspirada en las prácticas de [`github/awesome-copilot`](https://github.com/github/awesome-copilot) (`create-readme`, `architecture-blueprint-generator` y `documentation-writer` / Diátaxis): claridad, precisión verificada en código real, formato GFM limpio y orientación práctica para que cualquier desarrollador entienda y levante el proyecto rápidamente.

## Cuándo Usar (y Cuándo NO Usar)

- **Úsala cuando** el usuario pida explícitamente: *"documenta este sistema"*, *"crea la documentación básica / ficha técnica"*, *"genera el README técnico del proyecto"* o invoque `dtic-system-docs`.
- **No la ejecutes automáticamente** durante una auditoría de seguridad (`dtic-security-audit`), ni la uses para documentar incidentes forenses o hallazgos de vulnerabilidades.

## Reglas Fundamentales

1. **Solo hechos verificados en el código:** documenta únicamente tecnologías, módulos, rutas, tablas y comandos realmente presentes en el repositorio. Si un dato administrativo no está en el código (p. ej. responsable funcional o servidor de producción), escribe `[Por completar por el responsable]` sin inventar.
2. **Cero secretos o credenciales:** nunca copies valores reales desde `.env`, archivos de conexión o configs; documenta únicamente el **nombre** de cada variable de entorno y su propósito.
3. **100% pasiva sobre el código auditado:** solo lee el proyecto y escribe el archivo de documentación solicitado (sin modificar el código de la aplicación ni ejecutar despliegues).

## Flujo de Trabajo

### Paso 1: Inventario y Análisis del Repositorio
1. Si está disponible, ejecuta primero el script de reconocimiento para obtener el panorama inicial del stack:
   ```bash
   python3 .agents/skills/dtic-repo-recon/scripts/detect_stack.py <ruta_del_repositorio>
   ```
   *(en Windows PowerShell usa `python`).*
2. Inspecciona los archivos clave del proyecto:
   - Manifiestos y dependencias (`composer.json`, `package.json`, `pom.xml`, `build.gradle`, `*.csproj`, `requirements.txt`, `pyproject.toml`).
   - Estructura de carpetas, puntos de entrada (`index.php`, `routes/`, `app/`, `src/`, `controllers/`).
   - Capa de datos (modelos, migraciones, esquemas SQL, archivos de conexión).
   - Configuración y operación (`.env.example`, `Dockerfile`, `docker-compose.yml`, `.htaccess`, `nginx.conf`, scripts de inicio).

### Paso 2: Redactar el Borrador Estructurado en Markdown
Redacta el documento siguiendo la plantilla [resources/system-doc-template.md](./resources/system-doc-template.md) en español claro y conciso, usando GitHub Flavored Markdown (tablas limpias y un diagrama Mermaid simple de arquitectura que refleje la estructura real del sistema) y guárdalo como fuente editable (por defecto `docs/DOCUMENTACION_SISTEMA.md`).

### Paso 3: Exportar el Reporte de Documentación a PDF A4
Convierte obligatoriamente el archivo Markdown generado a **PDF A4 institucional DTIC – USFX** usando el script [scripts/render_system_doc_pdf.py](./scripts/render_system_doc_pdf.py):

- **En Linux / macOS:**
  ```bash
  python3 .agents/skills/dtic-system-docs/scripts/render_system_doc_pdf.py docs/DOCUMENTACION_SISTEMA.md -o docs/DOCUMENTACION_SISTEMA.pdf
  ```
  *(Desde la raíz del repo `audit-dtic` también puedes ejecutar `./dtic-doc-pdf docs/DOCUMENTACION_SISTEMA.md -o docs/DOCUMENTACION_SISTEMA.pdf`.)*
- **En Windows (PowerShell / CMD / Laragon):**
  ```powershell
  python .agents/skills/dtic-system-docs/scripts/render_system_doc_pdf.py docs/DOCUMENTACION_SISTEMA.md -o docs/DOCUMENTACION_SISTEMA.pdf
  ```

> **Compatibilidad multiplataforma:** el script usa automáticamente `pycairo` + `PangoCairo` cuando están instalados (PDF vectorial con membrete DTIC–USFX y encabezados de tabla repetidos) y cambia de forma transparente a un generador PDF 1.4 en **Python puro sin dependencias externas** (`--engine pure`) en equipos Windows o sin librerías gráficas.

### Paso 4: Verificar y Presentar en Chat
- Comprueba que el archivo `.pdf` exista y tenga tamaño > 0 (y ejecútale `pdfinfo` si está disponible en el entorno).
- Muestra en el chat un **resumen breve** con la ficha técnica principal, la ruta exacta en texto plano del **PDF generado** (`docs/DOCUMENTACION_SISTEMA.pdf`) y su fuente editable (`docs/DOCUMENTACION_SISTEMA.md`), más la lista de campos marcados como `[Por completar por el responsable]` si quedó algún dato administrativo pendiente.
