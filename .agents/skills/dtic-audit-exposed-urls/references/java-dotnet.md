# Referencia Java / .NET — URLs Expuestas (Spring Boot, Jakarta EE, ASP.NET)

## Patrones de Búsqueda Rápida

```bash
# Spring Boot: rutas permitidas y anotaciones
rg -n "permitAll|web\.ignoring|requestMatchers|antMatchers|@(Get|Post|Put|Patch|Delete|Request)Mapping|@(PreAuthorize|Secured|RolesAllowed)" --glob "*.{java,kt}"
rg -n "management\.endpoints\.web\.exposure" --glob "*.{properties,yml,yaml}"

# ASP.NET: atributos de autorización y configuración
rg -n "\[AllowAnonymous\]|\[Authorize|Map(Get|Post|Put|Delete)\(|UseDeveloperExceptionPage|UseSwagger" --glob "*.cs"
```

## Puntos Críticos

### 1. Java / Spring Boot
- **Configuración de `SecurityFilterChain`:**
  - Revisar `permitAll()` y `web().ignoring()` buscando patrones amplios (`/api/**`, `/admin/**`, `/**`) o reglas que aplican solo a un método HTTP.
  - Recordar discrepancias de normalización (`trailing slash`, `;`, case-sensitivity) entre matchers antiguos (`antMatchers`) y controladores.
- **Autorización faltante en métodos:** si la seguridad por URL permite usuarios autenticados generales, comprobar si los endpoints sensibles tienen `@PreAuthorize("hasRole('ADMIN')")` o validación de pertenencia en el servicio (IDOR).
- **Spring Boot Actuator & Swagger:**
  - `management.endpoints.web.exposure.include=*` expone `/actuator/env`, `/actuator/heapdump`, `/actuator/mappings`, `/actuator/beans` (crítico si no exige rol `ADMIN`).
  - `/swagger-ui.html` o `/v3/api-docs` expuestos sin necesidad en producción revelan toda la superficie de API.

### 2. ASP.NET Core / ASP.NET MVC
- **`[AllowAnonymous]`:** revisar cada controlador o acción marcada con `[AllowAnonymous]` para confirmar que no exponga operaciones sensibles o reportes.
- **Ausencia de `FallbackPolicy` o `[Authorize]`:** en controladores sin `[Authorize]` a nivel de clase ni política global `RequireAuthenticatedUser()`, todas las acciones quedan públicas por defecto.
- **IDOR:** en acciones con `int id` o `Guid id`, validar que el recurso pertenezca a `User.FindFirstValue(ClaimTypes.NameIdentifier)` o que el usuario tenga el rol requerido.
- **Debug/Swagger en producción:** `app.UseDeveloperExceptionPage()` o `app.UseSwaggerUI()` fuera de `if (app.Environment.IsDevelopment())`.
