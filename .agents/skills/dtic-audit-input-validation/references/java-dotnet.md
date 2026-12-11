# Referencia Java / .NET — Validación de Entrada, Over-posting y Sinks

## Patrones de Búsqueda Rápida (`rg`)

```bash
# Java Spring: DTOs, validación, comandos, archivos
rg -n "@RequestBody|@RequestParam|@PathVariable|@ModelAttribute|@Valid\b|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|MultipartFile" --glob "*.{java,kt}"

# .NET: ModelState, Bind, archivos, comandos
rg -n "\[FromBody\]|\[FromForm\]|ModelState\.IsValid|IFormFile|Process\.Start|Path\.Combine|Html\.Raw" --glob "*.cs"
```

## Patrones Vulnerables vs. Seguros

### 1. Java / Spring Boot
- **Validación ausente en DTOs:** `@RequestBody` o `@ModelAttribute` sin `@Valid` / `@Validated` ignora todas las anotaciones `@NotBlank`, `@Size`, `@Min`, `@Max`, `@Pattern` del DTO.
- **Over-posting:** recibir directamente una entidad `@Entity` de JPA como parámetro `@RequestBody Usuario usuario` en lugar de un DTO dedicado permite alterar relaciones o campos como `rol` / `activo`.
- **Archivos y Path Traversal (`MultipartFile` / `Paths.get`):**
  ```java
  // SEGURO: normalizar y verificar que pertenece al directorio base
  Path base = Paths.get("/var/dtic_storage/uploads").toAbsolutePath().normalize();
  Path target = base.resolve(safeUuidFilename).normalize();
  if (!target.startsWith(base)) {
      throw new IllegalArgumentException("Ruta no permitida");
  }
  ```
- **Command Injection:** evitar `sh -c` o `/bin/bash -c` con `ProcessBuilder`; pasar el binario y argumentos separados sin shell.

### 2. ASP.NET Core / MVC
- **Over-posting:** usar DTOs/ViewModels en lugar de enlazar entidades de Entity Framework directamente en `[HttpPost]`, o usar `[Bind("Nombre,Email")]` (en MVC tradicional).
- **Validación:** en controladores sin `[ApiController]`, verificar explícitamente `if (!ModelState.IsValid) return BadRequest(ModelState);` antes de operar.
- **Path Traversal (`Path.Combine`):** `Path.Combine("/uploads", userInput)` **es peligroso** si `userInput` empieza con `/` o `\`, porque `Path.Combine` descarta el primer argumento! Usar `Path.GetFileName(userInput)` o verificar `Path.GetFullPath(combined).StartsWith(baseFullPath + Path.DirectorySeparatorChar)`.
- **XSS en Razor:** evitar `@Html.Raw(modelo.Campo)` con entradas controladas por el usuario.
