# Referencia PHP — URLs Expuestas (Nativo, CodeIgniter, Laravel, Symfony)

## Patrones de Búsqueda Rápida (`rg` / `grep`)

```bash
# Scripts PHP con acceso directo (legado) sin validación de sesión visible
rg -n "(\$_GET|\$_POST|\$_REQUEST)" --glob "*.php"
rg -n "session_start|\$_SESSION" --glob "*.php"

# Laravel: rutas y middlewares
rg -n "Route::(get|post|put|patch|delete|any|match|resource)" routes/
rg -n "withoutMiddleware|except\(" routes/ app/

# CodeIgniter: rutas y filtros
rg -n "\$route\[" application/config/routes.php 2>/dev/null || true
rg -n "\$routes->" app/Config/Routes.php app/Config/Filters.php 2>/dev/null || true

# Debug / herramientas administrativas expuestas
rg -n "APP_DEBUG\s*=\s*true|phpinfo\(|Telescope|Debugbar|whoops" --glob "*.php" --glob ".env*"
```

## Puntos Críticos por Framework

### 1. PHP Nativo / Legado
- **Archivo público sin sesión:** Todo `.php` en `public/` o raíz web es una URL directa. Si no incluye `auth_check.php` / verificación de `$_SESSION['usuario_id']` + rol al inicio del archivo (antes de consultas o salida), queda expuesto.
- **IDOR típico:**
  ```php
  // VULNERABLE: solo verifica si existe sesión, no si el kardex es del usuario
  session_start();
  if (!isset($_SESSION['id_usuario'])) { header('Location: login.php'); exit; }
  $id = (int) $_GET['id_estudiante'];
  $res = mysqli_query($conn, "SELECT * FROM kardex WHERE id_estudiante = $id");
  ```
  **Remediación:** usar `$_SESSION['id_usuario']` para el rol estudiante o validar rol explícito (`admin`/`kardex`) antes de consultar otro `id_estudiante`.

### 2. Laravel
- Revisar `routes/web.php` y `routes/api.php` (y `bootstrap/app.php` en Laravel 11+): rutas fuera del grupo `middleware(['auth', ...])` o con `->withoutMiddleware(...)`.
- Verificar que rutas de administración usen un middleware de rol/Policy (`can:...`, `role:...`), no solo `auth`.
- Confirmar que en `Route Model Binding` o controladores (`show($id)`, `download($id)`) se llame `$this->authorize('view', $modelo)` o se filtre por `auth()->id()`.
- Revisar si `Laravel Telescope` o `Horizon` solo verifican `app()->environment('local')` o un `Gate::define('viewTelescope', ...)` estricto.

### 3. CodeIgniter 3 / 4
- **CI3:** revisar si el constructor `__construct()` del controlador valida sesión o hereda de un `MY_Controller` autenticado. Un controlador que hereda directo de `CI_Controller` suele quedar público.
- **CI4:** revisar `app/Config/Filters.php` (lista `except` del filtro `auth`) y `app/Config/Routes.php`.

## Checklist de Cierre
- Todo endpoint privado exige middleware de sesión/token **y** verificación de rol/pertenencia.
- Ningún archivo `.sql`, `.bak`, `.zip`, `.env` o `phpinfo()` vive dentro de `public/` o `htdocs/`.
