# Referencia Node.js — URLs Expuestas (Express, NestJS, Next.js, Fastify)

## Patrones de Búsqueda Rápida

```bash
# Definición de rutas Express / Fastify
rg -n "\.(get|post|put|patch|delete|all|use)\(['\"/]" --glob "*.{js,ts}"

# NestJS decoradores públicos o falta de Guards
rg -n "@(Controller|Get|Post|Put|Patch|Delete|Public|UseGuards)" --glob "*.ts"

# Next.js API Routes / App Router handlers
rg -n "export (async )?function (GET|POST|PUT|PATCH|DELETE)|export default" pages/api/ app/api/ src/app/api/ 2>/dev/null || true

# Swagger / CORS permisivo
rg -n "swagger|SwaggerModule|cors\(|Access-Control-Allow-Origin" --glob "*.{js,ts}"
```

## Puntos Críticos por Framework

### 1. Express / Fastify
- **Orden de registro de middlewares:** en Express, una ruta registrada **antes** de `app.use(authMiddleware)` queda sin autenticación aunque exista el middleware más abajo.
- **Rutas administrativas / exportación sin guard:**
  ```javascript
  // VULNERABLE: ruta admin sin middleware de auth ni rol
  router.get('/api/admin/export', controller.exportUsers);

  // SEGURO: autenticación + autorización por rol
  router.get('/api/admin/export', requireAuth, requireRole('admin'), controller.exportUsers);
  ```
- **IDOR:** en `req.params.id` o `req.query.userId`, comprobar `record.ownerId === req.user.id || req.user.role === 'admin'`.

### 2. NestJS
- Verificar si existe un `APP_GUARD` global en `AppModule` antes de marcar rutas sin `@UseGuards(...)` como expuestas (evitar falsos positivos).
- Revisar el decorador `@Public()` o `@AllowAnonymous()` para confirmar que no marque endpoints internos, admin o de mutación.
- Confirmar que `@UseGuards(JwtAuthGuard)` esté acompañado de un `RolesGuard` cuando el endpoint es privilegiado.

### 3. Next.js (Pages API / App Router / Server Actions)
- Cada archivo en `pages/api/**`, `app/api/**/route.ts` y cada función `'use server'` es un endpoint HTTP invocables directamente: verificar que llame a `getServerSession` / `auth()` / verificación de token y rol al inicio, no solo en el layout de la UI.
- Revisar `middleware.ts`: el `matcher` puede dejar rutas `/api/...` excluidas por error o basarse en patrones de ruta normalizables.

### 4. CORS y Documentación API
- **CORS peligroso:** `cors({ origin: '*', credentials: true })` o reflejar `req.headers.origin` sin lista blanca permite acceso no autorizado desde cualquier origen si hay cookies/sesión.
- **Swagger / GraphQL:** verificar que `/api-docs`, `/swagger` o GraphQL Introspection estén deshabilitados o protegidos en producción (`process.env.NODE_ENV !== 'production'`).
