# Referencia PHP — SQL Injection (Nativo, PDO, Laravel, CodeIgniter)

## Patrones de Búsqueda Rápida (`rg`)

```bash
# Drivers nativos PHP (mysqli / PDO)
rg -n "(mysqli_query|->query\(|->exec\(|->prepare\()" --glob "*.php"
rg -n "mysql_query\(" --glob "*.php"

# Laravel: escapes del query builder
rg -n "(DB::raw|DB::select|DB::statement|DB::unprepared|whereRaw|orWhereRaw|selectRaw|orderByRaw|groupByRaw|havingRaw)" --glob "*.php"

# CodeIgniter
rg -n "->db->query\(|->where\([^,]+,|->order_by\(" --glob "*.php"
```

## Patrones Vulnerables vs. Seguros

### 1. `mysqli` y `PDO` (PHP Nativo / Legado)
```php
// VULNERABLE: interpolación directa en mysqli_query o PDO::query
$ci = $_GET['ci'];
$res = mysqli_query($conn, "SELECT * FROM estudiantes WHERE ci = '$ci'");
$stmt = $pdo->query("SELECT * FROM notas WHERE gestion = '" . $_POST['gestion'] . "'");

// SEGURO: Prepared statements con placeholders
$stmt = $conn->prepare("SELECT * FROM estudiantes WHERE ci = ?");
$stmt->bind_param("s", $ci);
$stmt->execute();

$stmt = $pdo->prepare("SELECT * FROM notas WHERE gestion = :gestion");
$stmt->execute([':gestion' => $_POST['gestion']]);
```

### 2. Laravel (`DB::raw` / `*Raw`)
```php
// VULNERABLE: variable interpolada dentro de whereRaw / orderByRaw / DB::select
$q = $request->input('buscar');
$users = DB::table('usuarios')->whereRaw("nombre LIKE '%$q%'")->get();
$orden = $request->input('sort');
$lista = Est::orderByRaw("$orden DESC")->get();

// SEGURO: pasar bindings como segundo argumento y usar allowlist para columnas
$users = DB::table('usuarios')->where('nombre', 'LIKE', '%' . $q . '%')->get();

$allowedSorts = ['created_at', 'apellidos', 'codigo'];
$sort = in_array($request->input('sort'), $allowedSorts, true) ? $request->input('sort') : 'created_at';
$lista = Est::orderBy($sort, 'desc')->get();
```

### 3. CodeIgniter 3 / 4
```php
// VULNERABLE
$this->db->query("SELECT * FROM tramites WHERE codigo = '" . $codigo . "'");
$this->db->where("estado = '$estado'", null, false); // escape desactivado!

// SEGURO: bindings en query() o Active Record estándar
$this->db->query("SELECT * FROM tramites WHERE codigo = ?", [$codigo]);
$this->db->where('estado', $estado);
```

## Trampas Comunes / Falsos Positivos en PHP
- `PDO::prepare("SELECT ... WHERE id = :id")` + `$stmt->execute(['id' => $id])` **es seguro**.
- `mysqli_real_escape_string` sin comillas (ej. `WHERE id = $id` numérico) **sigue siendo vulnerable** si el parámetro no es numérico o no tiene comillas.
- `addslashes()` **no** es protección válida contra SQLi (especialmente con codificaciones multibyte).
