---
name: dtic-audit-input-validation
description: >-
  Audita validación de datos de entrada en el servidor, Mass Assignment (Over-posting), subida insegura de archivos, Path Traversal y sinks peligrosos (XSS, Command Injection, Open Redirect, SSRF) en repositorios DTIC USFX.
  Úsala tras dtic-repo-recon para verificar que toda entrada externa sea validada y tipada antes de usarse.
---

# DTIC Audit Input Validation — Auditoría de Validación de Datos de Entrada

Skill especializada en auditar la validación de entradas en la frontera del servidor (basada en validación por esquema de `security-and-hardening`, control de formas/parsers de `security-audit` y trazado de entradas controladas por el usuario de `security-review`).

## Regla 0 — Reconocimiento Previo Obligatorio

1. Verifica si ya existe un **Perfil del Repositorio** generado por `dtic-repo-recon`.
2. **Si no existe**, ejecuta primero `python3 .agents/skills/dtic-repo-recon/scripts/detect_stack.py <ruta_repo>` (en Windows `python ...`) para localizar los puntos de entrada y librerías de validación del proyecto.
3. **Carga progresiva:** lee **únicamente** las guías del stack detectado:
   - PHP / Laravel / CodeIgniter / Symfony / nativo → [references/php.md](./references/php.md)
   - Node.js / Express / NestJS / Next.js → [references/node.md](./references/node.md)
   - Java (Spring Boot, Bean Validation) / .NET (DataAnnotations, FluentValidation) → [references/java-dotnet.md](./references/java-dotnet.md)
   - Python (Django, DRF, Flask, FastAPI/Pydantic) → [references/python.md](./references/python.md)

## Modo 100% Pasivo y Defensivo

- Solo lectura sobre código fuente del repositorio.
- **Prohibido** enviar peticiones o archivos de prueba a servidores en línea.

## Los 4 Pilares de Validación de Entrada

### 1. Validación en Servidor: Tipo, Formato, Rango y Límites (CWE-20)
- **Validación ausente o solo en cliente:** formularios con `required`/`pattern`/`min`/`max` únicamente en HTML/JS mientras el backend lee directo `$_POST`, `req.body` o `request.json` sin validar.
- **Integridad de negocio y tipos:** aceptar montos o cantidades negativas (`<= 0`), notas fuera de rango (`0..100`), estados inválidos, strings donde se espera un entero o arreglos/objetos inesperados (*type confusion*, especialmente en JSON/PHP).
- **Recálculo de montos, aranceles y reglas de negocio en servidor (CWE-602 / CWE-840):** nunca confiar en campos críticos enviados desde el cliente (`monto`, `precio`, `arancel`, `total`, `descuento`, `nota_final`, `pagado`); el servidor debe recalcularlos desde la base de datos o catálogo oficial.
- **Paginación, tamaño de payload y límites de tasa (CWE-770 / CWE-307):** parámetros `limit`, `per_page`, `size`, `pageSize` o arreglos sin tope máximo en el servidor (ej. `?limit=9999999`), ausencia de límite de tamaño de cuerpo (`body` JSON/form) y falta de *rate limiting* en `/login`, recuperación de contraseña o endpoints públicos costosos.

### 2. Mass Assignment / Over-posting (CWE-915)
- Pasar el cuerpo completo del request (`$request->all()`, `req.body`, `$_POST`, JSON deserializado directo a una entidad/modelo ORM) hacia `create()`, `update()`, `fill()`, `save()` o `Object.assign()`.
- Riesgo crítico: un usuario modifica campos protegidos como `role`, `rol_id`, `is_admin`, `estado`, `verificado`, `aprobado`, `saldo` o `id_usuario`.
- Verificar si el modelo define `$fillable` (lista blanca) vs `$guarded = []` (peligroso), DTOs estrictos o selección explícita de campos permitidos.

### 3. Subida de Archivos y Rutas de Archivo (CWE-434 / CWE-22)
- **Subida insegura de archivos (CWE-434):**
  - Falta de lista blanca estricta de extensiones permitidas (usar lista negra como bloquear solo `.php` es insuficiente: `.phtml`, `.phar`, `.php5`, `.svg`, `.html` siguen siendo riesgosos).
  - Confiar solo en `$_FILES['f']['type']` o `file.mimetype` (cabecera `Content-Type` enviada por el cliente) sin inspeccionar el contenido real (*magic bytes* / `finfo_file`).
  - Ausencia de límite de tamaño en el servidor.
  - Guardar el archivo con el nombre original enviado por el usuario (`$_FILES['f']['name']`, `file.originalname`) y dentro de un directorio accesible/ejecutable del webroot (`/public/uploads/`).
- **Path Traversal en descargas, lecturas o borrados (CWE-22):**
  - Concatenar parámetros (`?file=`, `?ruta=`, `?doc=`) a rutas de disco (`fopen`, `readfile`, `sendFile`, `res.download`, `unlink`) sin `basename()` ni verificación de ruta canónica (`realpath()` / `Path.resolve()`) dentro del directorio raíz permitido.

### 4. Entradas sin Sanitizar hacia Sinks Peligrosos (XSS, Command Injection, Open Redirect, SSRF)
- **XSS (CWE-79):** salidas sin escape (`echo $_GET[...]`, `{!! $var !!}`, `dangerouslySetInnerHTML`, `v-html`, `innerHTML`, `|safe`, `@Html.Raw`) y URLs controladas por el usuario en `href`/`src` sin rechazar esquemas peligrosos como `javascript:`.
- **Command Injection (CWE-78):** entradas en `exec()`, `shell_exec()`, `system()`, `passthru()`, `proc_open()`, `child_process.exec()`, `os.system()`, `subprocess(..., shell=True)`, `Runtime.getRuntime().exec()`.
- **Open Redirect (CWE-601):** redirección sin validar dominio/ruta interna (`header("Location: " . $_GET['next'])`, `res.redirect(req.query.next)`).
- **SSRF (CWE-918):** el servidor realiza peticiones HTTP (`curl`, `file_get_contents`, `fetch`, `axios`, `requests.get`) hacia una URL controlada por el usuario sin lista blanca de hosts ni bloqueo de IPs privadas/internas.

## Filtro de Falsos Positivos

- **No marques** faltas de validación cuando exista un middleware, `FormRequest`, DTO con `ValidationPipe` global, `Schema`/`Zod` middleware o modelo `Pydantic` validando exactamente ese parámetro antes de llegar al controlador.
- **No marques** XSS donde el motor de plantillas escapa por defecto (`{{ $var }}` en Blade, `{var}` en React/JSX, `{{ var }}` en Django/Jinja2/Vue) salvo que se use el modificador inseguro (`{!! !!}`, `|safe`, `v-html`, `dangerouslySetInnerHTML`).
- **No marques** `realpath()`/`send_file` si la ruta se construye exclusivamente a partir de un registro verificado en BD o una constante del servidor (sin entrada del usuario).
- **No marques** como problema de seguridad la ausencia de validaciones cosméticas de UI cuando el backend sí valida tipo, formato, rango y autorización.

## Formato de Salida

Para cada hallazgo reporta:
- **ID, Título y CWE** (`CWE-20`, `CWE-915`, `CWE-434`, `CWE-22`, `CWE-79`, `CWE-78`, etc.)
- **Severidad** (`Crítico` / `Alto` / `Medio` / `Bajo`) y **Confianza** (`Alta` / `Media`)
- **Ubicación (`Archivo:Línea`)**
- **Flujo `Origen → Validación ausente/débil → Sink/Operación`**
- **Fragmento vulnerable**
- **Remediación:** validación estricta en servidor, DTO/lista blanca o manejo seguro de archivos con código corregido.

## Registro en Bitácora (Solo en Ejecución Independiente)

Cuando esta skill se ejecute de forma independiente (sin ser invocada desde `dtic-security-audit`), registra al finalizar una entrada `"mode": "pillar-audit"` con `"pillars_executed": ["input-validation"]` y sus conteos/brechas sanitizadas mediante [log_audit_run.py](../dtic-security-audit/scripts/log_audit_run.py).
