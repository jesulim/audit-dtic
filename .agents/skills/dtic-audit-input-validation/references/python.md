# Referencia Python — Validación de Entrada, Mass Assignment y Sinks

## Patrones de Búsqueda Rápida (`rg`)

```bash
# Entradas en Django / Flask / FastAPI
rg -n "request\.(GET|POST|args|form|json|data|FILES|files)|os\.system|subprocess\.|shell=True|pickle\.loads|yaml\.load|mark_safe|\|safe" --glob "*.py"
```

## Patrones Vulnerables vs. Seguros

### 1. Django / DRF
- **Serializers sin `fields` explícito o `fields = '__all__'`:** pueden exponer o permitir modificar campos internos (`is_staff`, `role`, `estado`). Declarar `fields = (...)` explícitamente y marcar campos críticos como `read_only_fields`.
- **Vistas fuera de DRF/Forms:** leer `request.POST['monto']` directo sin un `Form` o validación explícita de tipo/rango permite valores negativos, strings largos o tipos inválidos.
- **XSS:** evitar `mark_safe(entrada_usuario)` o `{{ var|safe }}` en plantillas Django.

### 2. Flask
- Validar payloads JSON con `Pydantic` / `marshmallow` en lugar de usar `request.json` crudo directamente en `Model(**request.json)` (Mass Assignment clásico).
- **Path Traversal (`send_file`):** usar `werkzeug.utils.secure_filename()` para limpiar nombres y `flask.send_from_directory(UPLOAD_DIR, safe_name)` en lugar de `send_file(os.path.join(...))`.

### 3. FastAPI
- Aprovechar `Pydantic` (`BaseModel`) con tipos estrictos (`conint(ge=1, le=100)`, `constr(max_length=120)`, `EmailStr`, `Literal[...]`) en parámetros `Query(...)` y cuerpos de petición.
- Para archivos (`UploadFile`), verificar tamaño por streaming, lista blanca de extensiones y *magic bytes* antes de guardar fuera del directorio estático.

### 4. Sinks Críticos en Python
- **Command Injection:** reemplazar `os.system(...)` y `subprocess.run(cmd, shell=True)` por `subprocess.run(["comando", arg1], shell=False, check=True)`.
- **Deserialización insegura:** nunca usar `pickle.loads()` ni `yaml.load()` (usar `yaml.safe_load()` o `json.loads()`) sobre datos externos.
