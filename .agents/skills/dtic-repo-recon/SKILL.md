---
name: dtic-repo-recon
description: >-
  Realiza el reconocimiento obligatorio inicial de un repositorio antes de auditar seguridad en sistemas DTIC USFX.
  Úsala siempre como primer paso para detectar lenguajes, frameworks, motores de rutas, ORMs/drivers SQL,
  mecanismos de autenticación/validación, configuraciones web y archivos sensibles expuestos.
---

# DTIC Repo Recon — Reconocimiento Previo de Repositorio

Skill obligatoria de **Paso 1** (basada en la metodología de reconocimiento y mapeo de fronteras de confianza de `security-audit` y `security-review`). Ninguna skill de auditoría DTIC debe cazar vulnerabilidades sin contar primero con el **Perfil del Repositorio**.

## Modo de Operación

- **100% pasivo y de solo lectura:** inspecciona únicamente archivos del repositorio local. Prohibido contactar servidores desplegados, instalar dependencias o ejecutar código del proyecto auditado.

## Procedimiento Obligatorio

### Paso 1: Ejecutar el script determinista de detección
Ejecuta el script multiplataforma (Windows / Linux / macOS) sobre la raíz del repositorio objetivo:

```bash
python3 .agents/skills/dtic-repo-recon/scripts/detect_stack.py <ruta_del_repositorio>
# (en Windows PowerShell puedes usar `python`, y en Linux/macOS también está disponible `detect_stack.sh`)
```

> Si ejecutas desde otro repositorio donde instalaste esta skill, ajusta la ruta relativa a `./scripts/detect_stack.py` dentro del directorio de `dtic-repo-recon`.

### Paso 2: Validar límites de confianza y contexto real
Complementa la salida del script inspeccionando brevemente (solo lectura) los puntos clave detectados:

1. **Actores (*Principals*) y niveles de privilegio:** identifica roles reales (p. ej. público anónimo, estudiante, docente, administrativo, superadmin) y dónde se autentica cada uno.
2. **Frontera de entrada (*Entry Surface*):** confirma el archivo principal de entrada (`index.php`, `routes/web.php`, `routes/api.php`, `app.js`, `Program.cs`, `urls.py`, etc.) y si existen middlewares globales aplicados a grupos de rutas.
3. **Almacenes de datos, fotografías y documentación:** confirma qué motores SQL y qué carpetas utiliza la aplicación para guardar fotografías o documentación de usuarios (`fotos/`, `documentos/`, `adjuntos/`, `uploads/`, `storage/`), especificando si viven **dentro o fuera del `webroot`** y si hay archivos reales versionados en Git.
4. **Exclusiones legítimas:** identifica carpetas de pruebas, migraciones o scripts CLI internos que no están expuestos por HTTP (para evitar falsos positivos después).

### Paso 3: Emitir el Perfil del Repositorio

Devuelve exactamente el bloque **Perfil del Repositorio** generado por [detect_stack.py](./scripts/detect_stack.py) (o [detect_stack.sh](./scripts/detect_stack.sh)) enriquecido con una sección breve adicional:

```markdown
## 9. Fronteras de Confianza y Alcance (Confirmado por Lectura)
- **Actores / Roles identificados:** ...
- **Middlewares globales de autenticación:** ... (archivo:línea)
- **Puntos de entrada HTTP principales:** ...
- **Exclusiones (no expuestos por HTTP / solo tests):** ...
```

## Validación de la Ejecución

Antes de pasar a las skills de auditoría (`dtic-audit-exposed-urls`, `dtic-audit-sqli`, `dtic-audit-input-validation`), verifica que:
1. El script `detect_stack.sh` finalizó con código `0`.
2. Quedaron identificados explícitamente los archivos `references/*.md` recomendados para cargar en la siguiente fase.

## Registro en Bitácora (Solo en Ejecución Independiente)

Si `dtic-repo-recon` se ejecutó de forma aislada (fuera de `dtic-security-audit`) y detectaste tecnologías o helpers propios no reconocidos por `detect_stack.sh`, registra una entrada `"mode": "recon-only"` en [log_audit_run.py](../dtic-security-audit/scripts/log_audit_run.py) con `unmatched_tech`, `stacks_detected` y `frameworks_and_drivers` (sin URLs ni secretos).
