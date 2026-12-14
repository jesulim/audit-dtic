---
name: dtic-audit-exposed-urls
description: >-
  Audita URLs expuestas, rutas sin autenticación o autorización, IDOR y archivos/configuraciones sensibles en repositorios de código DTIC USFX.
  Úsala tras ejecutar dtic-repo-recon (o cuando se pida revisar exposición de endpoints, control de acceso o archivos sensibles en el código).
---

# DTIC Audit Exposed URLs — Auditoría de URLs y Recursos Expuestos

Skill especializada en detectar exposición de rutas, fallos de control de acceso (CWE-284 / CWE-862 / CWE-639) y archivos o configuraciones sensibles en repositorios de código. Adapta la disciplina de *inventario de puntos de entrada*, *comparación entre rutas hermanas* y *controles ausentes* de `security-audit`, junto con las reglas anti-falsos positivos de `security-review` y `security-and-hardening`.

## Regla 0 — Reconocimiento Previo Obligatorio

1. Verifica si ya existe un **Perfil del Repositorio** generado por `dtic-repo-recon`.
2. **Si no existe**, ejecuta primero `python3 .agents/skills/dtic-repo-recon/scripts/detect_stack.py <ruta_repo>` (en Windows `python ...`) y confirma los puntos de entrada y middlewares globales antes de cazar vulnerabilidades.
3. **Carga progresiva:** lee **únicamente** las referencias que correspondan al stack detectado:
   - PHP / Laravel / CodeIgniter / Symfony / nativo → [references/php.md](./references/php.md)
   - Node.js / Express / NestJS / Next.js / Fastify → [references/node.md](./references/node.md)
   - Java / Spring Boot / ASP.NET → [references/java-dotnet.md](./references/java-dotnet.md)
   - Python / Django / Flask / FastAPI → [references/python.md](./references/python.md)
   - `.htaccess` / Nginx / Apache / IIS / Docker / CORS → [references/webservers-config.md](./references/webservers-config.md)

## Modo 100% Pasivo y Defensivo

- Analiza únicamente código fuente y configuraciones en disco.
- **Prohibido** hacer peticiones HTTP a URLs desplegadas, probar credenciales reales o redactar scripts de ataque.
- **Confidencialidad de secretos:** si detectas archivos `.env` o credenciales expuestas, **nunca** imprimas sus valores reales en el informe; reporta únicamente el nombre de la variable y `archivo:línea`.

## Flujo de Auditoría

### Paso 1: Construir el Ledger de Cobertura de Rutas (*Entry-Point Coverage Ledger*)
Enumera todas las rutas, endpoints API, controladores y scripts directos accesibles por HTTP (incluidos archivos `.php` dentro de `public/` o la raíz web) y registra para cada uno:

| Ruta / Archivo | Método | Handler / Controlador | Auth Middleware | Check de Rol / Permiso | Check de Pertenencia (IDOR) | Estado |
|---|---|---|---|---|---|---|

### Paso 2: Auditar las 5 Clases de Exposición

1. **Rutas sin autenticación (CWE-306 / CWE-862)**
   - Endpoints de administración, reportes, exportación masiva (CSV/PDF/Excel), mantenimiento o modificación de estado sin middleware/sesión.
   - Rutas "ocultas" en frontend/menú que siguen activas en el backend.
   - Scripts `.php` sueltos en `public/` o raíz web que no pasan por un *front controller* ni validan `$_SESSION`.
   - **Comparación entre hermanos (*sibling comparison*):** si 9 endpoints `/admin/*` tienen guard de admin y 1 no, es un hallazgo prioritario.

2. **Falta de validación de rol / escalada vertical (CWE-863)**
   - Rutas que verifican únicamente si el usuario inició sesión (`auth`, `isset($_SESSION['user'])`), pero permiten que un rol inferior (p. ej. estudiante) ejecute acciones de docente o administrador.

3. **IDOR / Autorización a nivel de objeto y RLS (CWE-639)**
   - Parámetros en URL, query o body (`id`, `id_estudiante`, `ci`, `kardex_id`, `tramite_id`, `archivo_id`) usados directamente en consultas o descargas sin comprobar que el registro pertenezca al usuario autenticado (o que su rol tenga permiso explícito sobre ese registro). En proyectos con PostgreSQL/Supabase, verificar también si las políticas *Row Level Security* (RLS) están habilitadas y correctamente restringidas.

4. **Archivos sensibles, herramientas de debug y configuración web expuesta**
   - Archivos `.env` reales, dumps `.sql`, respaldos `.bak`/`.old`/`.zip`/`.tar.gz`, `phpinfo.php` o scripts de prueba (`test.php`, `debug.php`, `install.php`) dentro del árbol público.
   - Consolas/documentación expuestas sin restricción: Swagger/OpenAPI en producción, Spring Actuator (`/actuator/*`), Laravel Telescope/Horizon/Debugbar, GraphQL Playground/Introspection.
   - **Fuga de errores internos y consultas SQL (CWE-209):** bloques `catch` o manejadores globales que devuelven stack traces, rutas de disco o mensajes crudos de base de datos (`$e->getMessage()`, `err.stack`) al cliente en lugar de devolver un error genérico y registrar el detalle solo en logs internos.
   - Configuraciones inseguras de servidor web: `Options +Indexes` (*directory listing*), `autoindex on`, `.git/` o `.env` sin bloqueo en `.htaccess`/`nginx.conf`/`web.config`, `APP_DEBUG=true`, o CORS con `origin: *` combinado con `credentials: true`.
   - **HTTPS obligatorio y cabeceras de seguridad:** verificar redirección HTTP→HTTPS en producción y cabeceras básicas (`Strict-Transport-Security`, `X-Content-Type-Options`, `X-Frame-Options`); si el proyecto delega TLS/cabeceras a un proxy reverso externo no visible en el repo, registrarlo como **`Requiere verificación de despliegue`**.

5. **Carpetas de fotografías y documentación sensible (CWE-200 / CWE-552 / CWE-639)**
   - **Almacenamiento dentro del `webroot`:** verificar si el sistema guarda fotografías (estudiantes, docentes, carnets) o documentación (PDFs, CI, certificados, boletas, expedientes, comprobantes) en carpetas accesibles directamente por HTTP (`public/fotos/`, `web/uploads/`, `public/documentos/`, `storage/app/public/`). Si es así, cualquiera puede descargarlos directo por URL sin pasar por la sesión ni el controlador.
   - **Nombres de archivo predecibles / enumerables:** detectar esquemas como `<ci>.jpg`, `<ru>.png`, `<id_estudiante>.jpg` o `tramite_<id>.pdf` que permiten enumerar y descargar masivamente datos personales (PII).
   - **Control de acceso en controladores de entrega de archivos:** cuando una ruta/controlador sirve fotos o documentos (`ImagenController`, `descargar.php`, `getFoto`), comprobar que exige autenticación **y** valida rol o pertenencia (sin IDOR), leyendo los archivos desde almacenamiento **fuera del `webroot`**.
   - **PII versionada en Git y protección del servidor web:** alertar si existen fotos o documentos reales de usuarios commiteados dentro del repositorio Git, o si las carpetas de archivos carecen de bloqueo contra ejecución de scripts y listado de directorios.

## Filtro de Falsos Positivos

Antes de confirmar un hallazgo, verifica toda la cadena de ejecución:
- **No marques** una ruta si un grupo padre, `RouteServiceProvider`, `FilterConfig`, `SecurityFilterChain`, `[Authorize]` a nivel de clase o middleware global ya exige autenticación/rol antes de llegar al controlador.
- **No marques** rutas intencionalmente públicas y de solo lectura sin datos sensibles (p. ej. `/login`, `/health`, catálogo público de carreras, páginas informativas).
- **No marques** `.env.example` ni archivos dentro de carpetas de pruebas (`tests/`) o migraciones legítimas fuera del `webroot` como archivos expuestos en producción.
- Si la protección depende de un proxy reverso o WAF externo no visible en el repositorio, clasifica el ítem como **`Requiere verificación de despliegue`** con nivel de confianza **Media**, sin inflar la severidad.

## Formato de Salida

Para cada hallazgo confirmado o por verificar, reporta:
- **Identificador y Título** + **CWE** (`CWE-306`, `CWE-862`, `CWE-639`, `CWE-200`, etc.)
- **Severidad** (`Crítico` / `Alto` / `Medio` / `Bajo`) y **Confianza** (`Alta` / `Media`)
- **Ubicación (`Archivo:Línea`)**
- **Flujo / Evidencia:** ruta expuesta, ausencia de middleware/check y fragmento exacto de código.
- **Impacto concreto:** qué actor puede acceder a qué recurso/acción.
- **Remediación:** cambio mínimo en código o configuración para cerrarlo.

## Registro en Bitácora (Solo en Ejecución Independiente)

Cuando esta skill se ejecute de forma independiente (sin ser invocada desde `dtic-security-audit`), registra al finalizar una entrada `"mode": "pillar-audit"` con `"pillars_executed": ["exposed-urls"]` y sus conteos/brechas sanitizadas mediante [log_audit_run.py](../dtic-security-audit/scripts/log_audit_run.py).
