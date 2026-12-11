# Referencia Node.js — Validación de Entrada, Mass Assignment y Sinks

## Patrones de Búsqueda Rápida (`rg`)

```bash
# Uso directo de req.body / req.query sin validador visible
rg -n "req\.(body|query|params)" --glob "*.{js,ts}"
rg -n "\.(create|update|findByIdAndUpdate|findOneAndUpdate)\(\s*req\.body" --glob "*.{js,ts}"

# Subida / Path Traversal / Command Injection / XSS
rg -n "multer|originalname|res\.(download|sendFile)|fs\.(readFile|writeFile|unlink)|child_process\.exec|eval\(|dangerouslySetInnerHTML|v-html" --glob "*.{js,ts}"
```

## Patrones Vulnerables vs. Seguros

### 1. Validación por Esquema y Límites (`zod` / `joi` / `class-validator`)
```javascript
// VULNERABLE: req.body directo y paginación sin límite
const limit = Number(req.query.limit) || 20;
await User.update(req.body, { where: { id: req.params.id } });

// SEGURO: esquema estricto + tope máximo + lista blanca de campos
const UpdateSchema = z.object({
  nombre: z.string().trim().min(2).max(120),
  telefono: z.string().regex(/^[0-9+\- ]{6,20}$/).optional(),
});
const data = UpdateSchema.parse(req.body);
const limit = Math.min(Math.max(parseInt(req.query.limit, 10) || 20, 1), 100);
await User.update(data, { where: { id: req.user.id } });
```
- **NestJS:** verificar si `app.useGlobalPipes(new ValidationPipe({ whitelist: true, forbidNonWhitelisted: true }))` está activo en `main.ts`; sin `whitelist: true`, los campos extra del payload pueden filtrarse al servicio.

### 2. Path Traversal y `multer`
```javascript
// VULNERABLE: req.query.file directo a res.sendFile
res.sendFile(path.join('/uploads', req.query.file));

// SEGURO: resolver ruta canónica y verificar prefijo del directorio raíz
const BASE = path.resolve('/var/dtic_storage/uploads');
const target = path.resolve(BASE, String(req.query.file || ''));
if (!target.startsWith(BASE + path.sep)) {
  return res.status(400).json({ error: 'Ruta inválida' });
}
```
- En `multer`: configurar `limits: { fileSize: ... }`, `fileFilter` por extensión + verificación de *magic bytes* en servidor, y generar `filename` aleatorio (`crypto.randomUUID()`), nunca `file.originalname`.

### 3. Command Injection y XSS
- Reemplazar `child_process.exec("cmd " + input)` por `execFile("cmd", [input], { shell: false })`.
- Evitar `dangerouslySetInnerHTML` (React) y `v-html` (Vue) con datos de usuario o pasar primero por `DOMPurify.sanitize(...)`.
