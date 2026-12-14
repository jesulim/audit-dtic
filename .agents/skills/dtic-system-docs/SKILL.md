---
name: dtic-system-docs
description: >-
  Genera documentación técnica básica e información general de un sistema a partir de su repositorio de código fuente
  (ficha técnica, stack, arquitectura, módulos, base de datos, variables de entorno e instalación local).
  Es una skill independiente y NO forma parte del flujo automático de auditoría de seguridad (dtic-security-audit);
  úsala únicamente cuando el usuario pida explícitamente documentar un sistema, crear su ficha técnica o generar su README/documentación básica.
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

### Paso 2: Generar la Documentación Básica del Sistema
Redacta el documento siguiendo la plantilla [resources/system-doc-template.md](./resources/system-doc-template.md) en español claro y conciso, usando GitHub Flavored Markdown (tablas limpias y un diagrama Mermaid simple de arquitectura que refleje la estructura real del sistema).

### Paso 3: Guardar y Presentar en Chat
- Guarda el documento en la ruta que indique el usuario (por defecto `docs/DOCUMENTACION_SISTEMA.md` o `README.md` si pidió crear/actualizar el README principal).
- Muestra en el chat un **resumen breve** con la ficha técnica principal, la ruta exacta del archivo generado y los puntos marcados como `[Por completar por el responsable]` si quedó algún dato administrativo pendiente.
