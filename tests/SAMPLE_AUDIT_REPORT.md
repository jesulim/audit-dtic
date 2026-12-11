# Informe de Auditoría de Seguridad de Repositorio — DTIC USFX

- **Sistema / Repositorio:** `tests/fixtures` (validación integral sobre `php-legacy-app` y `node-express-api`)
- **Commit / Rama auditada:** fixtures locales de prueba (`2026-12-11`)
- **Fecha:** `2026-12-11`
- **Alcance:** Auditoría estática pasiva sobre código fuente (URLs expuestas, SQL Injection, Validación de datos de entrada)

---

## 1. Resumen Ejecutivo

La auditoría estática ejecutada sobre los dos repositorios de prueba (`php-legacy-app` y `node-express-api`) mediante la suite `dtic-security-audit` detectó **8 hallazgos confirmados** (4 Críticos, 3 Altos y 1 Medio) distribuidos en los 3 pilares exigidos por DTIC, y **0 falsos positivos** sobre los controles seguros (`kardex_seguro.php` y `updateOwnProfileSafe`).

### Matriz de Hallazgos

| Severidad | URLs Expuestas | SQL Injection | Validación de Entrada | Total |
|---|---:|---:|---:|---:|
| **Crítico** | 2 | 1 | 1 | **4** |
| **Alto** | 1 | 1 | 1 | **3** |
| **Medio** | 1 | 0 | 0 | **1** |
| **Bajo** | 0 | 0 | 0 | **0** |
| **Total confirmados** | **4** | **2** | **2** | **8** |

---

## 2. Perfil Técnico Detectado (`dtic-repo-recon`)

- **Lenguajes / Frameworks:**
  - `php-legacy-app`: PHP nativo (`composer.json`), 2 archivos `.php`, 1 archivo `.sql`.
  - `node-express-api`: Node.js / Express (`package.json`), 2 archivos `.js`.
- **Base de datos / ORM / Drivers:** `mysqli` y `PDO` (PHP); `Sequelize` (Node.js).
- **Autenticación / Autorización detectada:** `session_start()` y `$_SESSION` en `kardex_seguro.php`; middleware `requireAuth` en `routes.js` (ausente en `kardex_vulnerable.php` y en `/api/admin/export`).
- **Validación de entrada detectada:** `filter_input(..., FILTER_VALIDATE_INT)` en `kardex_seguro.php`; `zod` en `updateOwnProfileSafe` (ausente en los endpoints vulnerables).
- **Configuración web / Infraestructura:** `public/.htaccess` en `php-legacy-app`.
- **Fronteras de confianza y exclusiones:** los scripts dentro de `public/` son accesibles vía HTTP; `kardex_seguro.php` y `PATCH /api/me/profile` actúan como controles seguros verificados.

---

## 3. Cobertura de Rutas y Módulos Revisados

| Ruta / Endpoint / Script | Método | Controlador / Archivo | Autenticación | Autorización / IDOR | Estado |
|---|---|---|---|---|---|
| `public/kardex_vulnerable.php` | `GET`/`POST` | `tests/fixtures/php-legacy-app/public/kardex_vulnerable.php:1-16` | No | No | Vulnerable (DTIC-001, DTIC-003, DTIC-004) |
| `public/kardex_seguro.php` | `GET` | `tests/fixtures/php-legacy-app/public/kardex_seguro.php:1-23` | Sí (`$_SESSION`) | Sí (rol o dueño) | Seguro (0 hallazgos) |
| `public/backup_schema.sql` | `GET` | `tests/fixtures/php-legacy-app/public/backup_schema.sql:1-4` | N/A (estático) | Bloqueo faltante | Vulnerable (DTIC-005) |
| `public/.htaccess` | Config | `tests/fixtures/php-legacy-app/public/.htaccess:1` | N/A | Listado activo | Vulnerable (DTIC-008) |
| `/api/admin/export` | `GET` | `tests/fixtures/node-express-api/src/routes.js:8` | No | No | Vulnerable (DTIC-002) |
| `/api/users/search` | `GET` | `tests/fixtures/node-express-api/src/routes.js:11` | Sí (`requireAuth`) | N/A | Vulnerable (DTIC-006) |
| `/api/users/:id` | `PUT` | `tests/fixtures/node-express-api/src/routes.js:12` | Sí (`requireAuth`) | No (IDOR) | Vulnerable (DTIC-007) |
| `/api/me/profile` | `PATCH` | `tests/fixtures/node-express-api/src/routes.js:13` | Sí (`requireAuth`) | Sí (`req.user.id`) | Seguro (0 hallazgos) |

---

## 4. Detalle Técnico de Hallazgos Confirmados

### [DTIC-001] Endpoint PHP de Kárdex sin autenticación ni control de pertenencia (IDOR)
- **Pilar:** URLs Expuestas
- **Severidad:** Crítico | **Confianza:** Alta | **CWE:** `CWE-306` / `CWE-639`
- **Ubicación:** `tests/fixtures/php-legacy-app/public/kardex_vulnerable.php:5-10`
- **Flujo (`Origen → Destino`):** Petición HTTP anónima → `$_GET['id_estudiante']` (sin validar `$_SESSION`) → consulta directa de notas de cualquier estudiante.
- **Evidencia en código:**
  ```php
  5: // 1. URL expuesta + IDOR: falta session_start() / verificacion de sesion y rol
  6: $idEstudiante = $_GET['id_estudiante'] ?? '';
  9: $sql = "SELECT id, materia, nota FROM kardex WHERE id_estudiante = '" . $idEstudiante . "'";
  10: $resultado = mysqli_query($conn, $sql);
  ```
- **Impacto:** Cualquier actor externo sin sesión puede consultar registros académicos de cualquier estudiante.
- **Remediación recomendada:**
  ```php
  session_start();
  if (!isset($_SESSION['usuario_id'], $_SESSION['rol'])) {
      http_response_code(401);
      exit('No autenticado');
  }
  if ($_SESSION['rol'] !== 'admin' && (int) $_SESSION['usuario_id'] !== $idSolicitado) {
      http_response_code(403);
      exit('Acceso denegado');
  }
  ```

### [DTIC-002] Ruta administrativa `/api/admin/export` expuesta sin middleware de autenticación ni rol
- **Pilar:** URLs Expuestas
- **Severidad:** Crítico | **Confianza:** Alta | **CWE:** `CWE-862`
- **Ubicación:** `tests/fixtures/node-express-api/src/routes.js:8` y `tests/fixtures/node-express-api/src/users.controller.js:5-8`
- **Flujo (`Origen → Destino`):** Petición `GET /api/admin/export` sin `requireAuth` ni `requireRole` → `User.findAll({ attributes: ['id', 'ci', 'email', 'rol'] })`.
- **Evidencia en código:**
  ```javascript
  8: router.get('/api/admin/export', controller.exportUsers);
  ```
- **Impacto:** Exposición masiva de identidad (`id`, `ci`, `email`, `rol`) de todos los usuarios a actores no autenticados.
- **Remediación recomendada:**
  ```javascript
  router.get('/api/admin/export', requireAuth, requireRole('admin'), controller.exportUsers);
  ```

### [DTIC-003] SQL Injection por concatenación directa en `mysqli_query`
- **Pilar:** SQL Injection
- **Severidad:** Crítico | **Confianza:** Alta | **CWE:** `CWE-89`
- **Ubicación:** `tests/fixtures/php-legacy-app/public/kardex_vulnerable.php:6-10`
- **Flujo (`Origen → Destino`):** `$_GET['id_estudiante']` (línea 6) → concatenación literal en `$sql` (línea 9) → `mysqli_query($conn, $sql)` (línea 10).
- **Evidencia en código:**
  ```php
  6: $idEstudiante = $_GET['id_estudiante'] ?? '';
  9: $sql = "SELECT id, materia, nota FROM kardex WHERE id_estudiante = '" . $idEstudiante . "'";
  10: $resultado = mysqli_query($conn, $sql);
  ```
- **Impacto:** Lectura o manipulación arbitraria de la base de datos por un actor no autenticado.
- **Remediación recomendada:**
  ```php
  $stmt = $conn->prepare('SELECT id, materia, nota FROM kardex WHERE id_estudiante = ?');
  $stmt->bind_param('i', $idSolicitado);
  $stmt->execute();
  ```

### [DTIC-004] Subida de archivos sin validación de extensión, MIME real, tamaño ni ruta segura
- **Pilar:** Validación de Entrada
- **Severidad:** Crítico | **Confianza:** Alta | **CWE:** `CWE-434` / `CWE-22`
- **Ubicación:** `tests/fixtures/php-legacy-app/public/kardex_vulnerable.php:13-16`
- **Flujo (`Origen → Destino`):** `$_FILES['doc']['name']` y `$_FILES['doc']['tmp_name']` → `move_uploaded_file()` hacia `public/uploads/` dentro del webroot sin validación.
- **Evidencia en código:**
  ```php
  13: if (isset($_FILES['doc'])) {
  14:     $destino = __DIR__ . '/uploads/' . $_FILES['doc']['name'];
  15:     move_uploaded_file($_FILES['doc']['tmp_name'], $destino);
  16: }
  ```
- **Impacto:** Carga arbitraria de scripts ejecutables dentro del árbol público (`public/uploads/`) o escritura fuera de ruta mediante nombres manipulados.
- **Remediación recomendada:** Validar límite de tamaño, verificar tipo MIME real con `finfo(FILEINFO_MIME_TYPE)` contra lista blanca (`pdf`/`jpg`/`png`), generar nombre aleatorio con `random_bytes()` y almacenar fuera del `webroot`.

### [DTIC-005] Archivo de esquema SQL (`backup_schema.sql`) ubicado dentro del directorio público (`public/`)
- **Pilar:** URLs Expuestas
- **Severidad:** Alto | **Confianza:** Alta | **CWE:** `CWE-200` / `CWE-538`
- **Ubicación:** `tests/fixtures/php-legacy-app/public/backup_schema.sql:1-4`
- **Flujo (`Origen → Destino`):** Archivo `.sql` dentro de `public/` sin regla de denegación en `public/.htaccess`.
- **Evidencia en código:**
  ```sql
  1: -- Fixture de prueba para deteccion de dump SQL en webroot
  2: CREATE TABLE IF NOT EXISTS estudiantes_demo (
  ```
- **Impacto:** Descarga directa de estructura/respaldos SQL desde la web pública.
- **Remediación recomendada:** Mover fuera de `public/` (o eliminar del repositorio si es backup) y bloquear `.sql`/`.bak`/`.env` en `.htaccess`.

### [DTIC-006] SQL Injection en `sequelize.query` por interpolación en `LIKE` y `ORDER BY`
- **Pilar:** SQL Injection
- **Severidad:** Alto | **Confianza:** Alta | **CWE:** `CWE-89`
- **Ubicación:** `tests/fixtures/node-express-api/src/users.controller.js:11-18`
- **Flujo (`Origen → Destino`):** `req.query.q` y `req.query.sort` (líneas 12-13) → interpolación directa en template literal dentro de `sequelize.query(...)` (línea 15).
- **Evidencia en código:**
  ```javascript
  12: const term = req.query.q || '';
  13: const sort = req.query.sort || 'id';
  14: const rows = await sequelize.query(
  15:   `SELECT id, nombre, email FROM users WHERE nombre LIKE '%${term}%' ORDER BY ${sort} ASC`,
  ```
- **Impacto:** Cualquier usuario autenticado puede alterar la consulta SQL mediante `q` o `sort`.
- **Remediación recomendada:**
  ```javascript
  const ALLOWED_SORT = new Set(['id', 'nombre', 'email']);
  const sort = ALLOWED_SORT.has(req.query.sort) ? req.query.sort : 'id';
  const rows = await sequelize.query(
    `SELECT id, nombre, email FROM users WHERE nombre LIKE :term ORDER BY ${sort} ASC`,
    { replacements: { term: `%${req.query.q || ''}%` }, type: QueryTypes.SELECT }
  );
  ```

### [DTIC-007] Mass Assignment (Over-posting) e IDOR en `PUT /api/users/:id`
- **Pilar:** Validación de Entrada (y URLs Expuestas)
- **Severidad:** Alto | **Confianza:** Alta | **CWE:** `CWE-915` / `CWE-639`
- **Ubicación:** `tests/fixtures/node-express-api/src/users.controller.js:22-25` y `tests/fixtures/node-express-api/src/routes.js:12`
- **Flujo (`Origen → Destino`):** `req.body` y `req.params.id` sin esquema ni verificación de propiedad/rol → `User.update(req.body, { where: { id: req.params.id } })`.
- **Evidencia en código:**
  ```javascript
  22: exports.updateUserMassAssignment = async (req, res) => {
  23:   await User.update(req.body, { where: { id: req.params.id } });
  ```
- **Impacto:** Un usuario autenticado puede modificar cuentas ajenas (`params.id`) y sobrescribir atributos sensibles como `rol` o estado.
- **Remediación recomendada:** Validar `req.body` con un esquema estricto (`zod`) que permita únicamente campos editables y restringir el `where` a `req.user.id` (o validar rol `admin`).

### [DTIC-008] Listado de directorios habilitado en `.htaccess` (`Options +Indexes`)
- **Pilar:** URLs Expuestas
- **Severidad:** Medio | **Confianza:** Alta | **CWE:** `CWE-548`
- **Ubicación:** `tests/fixtures/php-legacy-app/public/.htaccess:1`
- **Flujo (`Origen → Destino`):** Directiva `Options +Indexes` en el árbol público.
- **Evidencia en código:**
  ```apache
  1: Options +Indexes
  ```
- **Impacto:** Permite listar archivos contenidos en `public/` y subcarpetas (`uploads/`, backups) cuando no existe `index.php`.
- **Remediación recomendada:** Cambiar a `Options -Indexes` y denegar archivos ocultos o extensiones sensibles (`FilesMatch`).

---

## 5. Puntos que Requieren Verificación de Despliegue

- **[VERIF-001]** `tests/fixtures/php-legacy-app/public/.htaccess` — Verificar con infraestructura si el VirtualHost de Apache tiene `AllowOverride All` (en cuyo caso `.htaccess` aplica) y confirmar que no exista ejecución PHP habilitada dentro de `/uploads/` en el servidor desplegado.

---

## 6. Plan de Mitigación Priorizado

1. **Inmediato (0–48 h — Críticos):** Cerrar `DTIC-001`..`DTIC-004` (proteger `kardex_vulnerable.php` y `/api/admin/export` con sesión/rol, parametrizar `mysqli_query` y asegurar `move_uploaded_file`).
2. **Corto plazo (1 semana — Altos):** Retirar `backup_schema.sql` de `public/`, parametrizar `sequelize.query` con lista blanca en `ORDER BY`, y aplicar `zod` + control de pertenencia en `PUT /api/users/:id`.
3. **Mantenimiento / Endurecimiento (Medios y Bajos):** Deshabilitar `Options -Indexes` y añadir reglas `FilesMatch` en `.htaccess`.
