# Referencia Python — SQL Injection (Django, SQLAlchemy, psycopg2, sqlite3, PyMySQL)

## Patrones de Búsqueda Rápida (`rg`)

```bash
# Drivers DB-API y SQLAlchemy
rg -n "\.execute\(|text\(" --glob "*.py"

# Django escape hatches
rg -n "\.raw\(|\.extra\(|RawSQL\(|connection\.cursor" --glob "*.py"
```

## Patrones Vulnerables vs. Seguros

### 1. DB-API (`psycopg2`, `sqlite3`, `pymysql`, `cx_Oracle`)
```python
# VULNERABLE: f-string, .format(), % o concatenación ANTES de pasar a execute()
cursor.execute(f"SELECT * FROM estudiantes WHERE ci = '{ci}'")
cursor.execute("SELECT * FROM estudiantes WHERE ci = '%s'" % ci)

# SEGURO: pasar parámetros como segundo argumento (tupla/dict)
cursor.execute("SELECT * FROM estudiantes WHERE ci = %s", (ci,))       # psycopg2 / pymysql
cursor.execute("SELECT * FROM estudiantes WHERE ci = ?", (ci,))        # sqlite3
```

### 2. Django ORM
```python
# VULNERABLE: .raw() / .extra() / RawSQL() con interpolación
Estudiante.objects.raw(f"SELECT * FROM est WHERE nombre = '{q}'")
Estudiante.objects.extra(where=[f"codigo = '{codigo}'"])

# SEGURO: ORM estándar o lista de params en .raw()
Estudiante.objects.filter(nombre=q)
Estudiante.objects.raw("SELECT * FROM est WHERE nombre = %s", [q])
```
- **Ordenamiento dinámico en Django:** `Model.objects.order_by(request.GET.get("sort"))` no suele provocar SQLi clásica, pero permite **exposición de datos / DoS** al ordenar por campos internos o relaciones (`user__password`); validar contra una lista blanca de campos permitidos.

### 3. SQLAlchemy
```python
# VULNERABLE: text() con f-string
session.execute(text(f"SELECT * FROM notas WHERE id = {nota_id}"))

# SEGURO: bindparams con :param
session.execute(text("SELECT * FROM notas WHERE id = :id"), {"id": nota_id})
```
