# Referencia PHP — Validación de Entrada, Subidas y Sinks Peligrosos

## Patrones de Búsqueda Rápida (`rg`)

```bash
# Entradas directas sin filtrar
rg -n "\$_(GET|POST|REQUEST|FILES|COOKIE)\[" --glob "*.php"
rg -n "->all\(\)|\$guarded\s*=\s*\[\s*\]" --glob "*.php"

# Subida y lectura de archivos
rg -n "move_uploaded_file|storeAs\(|readfile\(|file_get_contents\(|fopen\(|unlink\(" --glob "*.php"

# Sinks peligrosos (XSS, Command Injection, Deserialización, Redirect)
rg -n "\{\!\!|echo\s+\$_|exec\(|shell_exec\(|system\(|passthru\(|proc_open\(|unserialize\(|header\(['\"]Location:" --glob "*.php"
```

## Patrones Vulnerables vs. Seguros

### 1. Subida de Archivos en PHP (`move_uploaded_file`)
```php
// VULNERABLE: confía en nombre original y tipo enviado por el navegador
$dest = __DIR__ . '/uploads/' . $_FILES['doc']['name'];
move_uploaded_file($_FILES['doc']['tmp_name'], $dest);

// SEGURO: tamaño, extensión allowlist, MIME real con finfo, nombre aleatorio fuera de webroot
$file = $_FILES['doc'];
if ($file['error'] !== UPLOAD_ERR_OK || $file['size'] > 5 * 1024 * 1024) {
    throw new RuntimeException('Archivo inválido o demasiado grande.');
}
$finfo = new finfo(FILEINFO_MIME_TYPE);
$mime = $finfo->file($file['tmp_name']);
$allowed = ['application/pdf' => 'pdf', 'image/jpeg' => 'jpg', 'image/png' => 'png'];
if (!isset($allowed[$mime])) {
    throw new RuntimeException('Tipo de archivo no permitido.');
}
$safeName = bin2hex(random_bytes(16)) . '.' . $allowed[$mime];
move_uploaded_file($file['tmp_name'], '/var/dtic_storage/uploads/' . $safeName);
```

### 2. Mass Assignment en Laravel
```php
// VULNERABLE: actualiza cualquier columna enviada (ej. rol, estado, aprobado)
$user->update($request->all());

// SEGURO: usar únicamente los campos validados y definir $fillable en el modelo
$validated = $request->validate([
    'nombre' => ['required', 'string', 'max:120'],
    'telefono' => ['nullable', 'string', 'max:20'],
]);
$user->update($validated);
```

### 3. Path Traversal y XSS en PHP
- **Path Traversal:** usar `basename($nombre)` + `realpath()` comprobando que empiece con `realpath($baseDir) . DIRECTORY_SEPARATOR`.
- **XSS en PHP nativo:** escapar toda salida HTML con `htmlspecialchars($valor, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')`. En Laravel Blade, evitar `{!! $entradaUsuario !!}`.
- **Deserialización:** nunca pasar entradas HTTP a `unserialize()` (usar `json_decode`).
