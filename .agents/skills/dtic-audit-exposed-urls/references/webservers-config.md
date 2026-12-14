# Referencia Infraestructura Web — `.htaccess`, Nginx, Apache, IIS, Docker

## Patrones de Búsqueda Rápida

```bash
# Apache / .htaccess
rg -n "Options.*Indexes|Allow from all|Require all granted" --glob ".htaccess" --glob "*.conf"

# Nginx
rg -n "autoindex\s+on|location\s+/|proxy_pass|add_header.*Access-Control" --glob "*.conf"

# IIS (web.config)
rg -n "directoryBrowse|customErrors|allowAll" --glob "web.config"

# Docker / Compose
rg -n "EXPOSE|ports:|privileged:|--env|ENV " --glob "Dockerfile*" --glob "docker-compose*.yml" --glob "docker-compose*.yaml"

# HTTPS y cabeceras de seguridad
rg -n "Strict-Transport-Security|X-Content-Type-Options|X-Frame-Options|RewriteCond.*HTTPS|return 301 https" --glob ".htaccess" --glob "*.conf" --glob "web.config"
```

## Hallazgos Frecuentes en Despliegues Universitarios

### 1. Apache / `.htaccess`
- **Listado de directorios (`Options +Indexes`):** permite navegar carpetas como `/uploads/`, `/backups/`, `/logs/` o `/assets/`. Debe ser `Options -Indexes`.
- **Falta de bloqueo a archivos ocultos/respaldo:** un `.htaccess` en `public/` o raíz web debe denegar acceso a `.env`, `.git`, `.sql`, `.bak`, `.log`, `composer.json`, `package.json`:
  ```apache
  <FilesMatch "^\.|\.(env|sql|bak|old|log|git|zip|tar|gz)$">
      Require all denied
  </FilesMatch>
  ```
- **Ejecución PHP y acceso directo en carpetas de fotos/documentación (`uploads/`, `fotos/`, `documentos/`, `adjuntos/`):**
  - Las carpetas con fotografías o documentos sensibles (CI, certificados, expedientes) deben vivir **fuera del `webroot`** y servirse únicamente mediante un endpoint autenticado con control de pertenencia.
  - Si por legado residen dentro del árbol web, bloquear listado (`Options -Indexes`), ejecución de scripts (`php_flag engine off` / `<FilesMatch "\.(php|phtml|phar)$"> Require all denied </FilesMatch>`) y restringir el acceso directo HTTP cuando contengan datos personales.

### 2. Nginx
- **`autoindex on;`:** habilita listado de directorios; cambiar a `autoindex off;`.
- **Falta de bloqueo a `.git` y `.env`:** debe existir:
  ```nginx
  location ~ /\.(?!well-known) { deny all; }
  location ~* \.(sql|bak|old|zip|tar|gz|log)$ { deny all; }
  ```
- **Regla PHP demasiado amplia (`location ~ \.php$`):** sin `try_files $uri =404;` o exclusión de `/uploads/`, Nginx puede pasar rutas manipuladas o archivos subidos a `php-fpm`.
- **Alias traversal:** `location /static { alias /app/static/; }` (falta `/` al final del `location` cuando `alias` sí termina en `/`) permite escapar del directorio padre.

### 3. IIS (`web.config`)
- `<directoryBrowse enabled="true" />` expone directorios; fijar `enabled="false"`.
- `<customErrors mode="Off" />` o `<httpErrors errorMode="Detailed" />` expone stack traces y rutas internas en producción.

### 4. Docker / `docker-compose`
- Puertos internos de base de datos (`3306`, `5432`, `6379`, `27017`) o paneles administrativos publicados en `0.0.0.0:puerto` en lugar de `127.0.0.1:puerto` o red interna.
- Montaje de volúmenes del código completo (`.:/var/www/html`) exponiendo `.git` o `.env` dentro del webroot del servidor web.

### 5. HTTPS Obligatorio y Cabeceras de Seguridad
- Confirmar redirección forzada HTTP → HTTPS en entornos productivos (`return 301 https://$host$request_uri;` en Nginx o `RewriteRule` en Apache) y cabeceras mínimas de endurecimiento:
  - `Strict-Transport-Security: max-age=31536000; includeSubDomains` (HSTS)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: SAMEORIGIN` (o `DENY`)
- Si TLS y las cabeceras se aplican en un balanceador o proxy reverso externo no versionado en el repositorio, marcarlo en **Puntos que Requieren Verificación de Despliegue** en lugar de emitir un falso positivo.
