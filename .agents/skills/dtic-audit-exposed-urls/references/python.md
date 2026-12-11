# Referencia Python — URLs Expuestas (Django, DRF, Flask, FastAPI)

## Patrones de Búsqueda Rápida

```bash
# Django / DRF
rg -n "path\(|re_path\(|url\(|AllowAny|permission_classes|login_required|permission_required" --glob "*.py"
rg -n "DEBUG\s*=\s*True|ALLOWED_HOSTS" --glob "*.py"

# Flask / FastAPI
rg -n "@(app|bp|router)\.(route|get|post|put|patch|delete)|Depends\(" --glob "*.py"
rg -n "docs_url|redoc_url|openapi_url" --glob "*.py"
```

## Puntos Críticos

### 1. Django & Django REST Framework (DRF)
- **Vistas Django clásicas:** funciones en `views.py` sin `@login_required` ni `@permission_required`, o clases `View` sin `LoginRequiredMixin`.
- **DRF `AllowAny`:** revisar `DEFAULT_PERMISSION_CLASSES` en `settings.py` (si está en `AllowAny`, cualquier `APIView`/`ViewSet` sin `permission_classes` explícito es público) y usos locales de `permission_classes = [AllowAny]`.
- **IDOR en ViewSets/Querysets:** si `get_queryset()` devuelve `Modelo.objects.all()` sin filtrar por `request.user` ni aplicar una `BasePermission` con `has_object_permission`, cualquier usuario autenticado puede ver/modificar objetos de otros por ID.
- **`DEBUG = True`:** expone rutas, variables de entorno y stack traces completos en páginas de error; revisar si `DEBUG` se fuerza a `True` o usa un default inseguro sin variable de entorno.

### 2. Flask
- Rutas `@app.route(...)` o Blueprints sin `@login_required` ni `@bp.before_request` que valide la sesión.
- `app.run(debug=True)` en código de producción (habilita consola Werkzeug interactiva en errores).

### 3. FastAPI
- Endpoints que omiten `current_user: User = Depends(get_current_user)` o dependencias de rol (`Depends(require_admin)`), o routers montados sin `dependencies=[Depends(...)]`.
- `/docs`, `/redoc`, `/openapi.json` habilitados por defecto si no se restringen o deshabilitan (`docs_url=None`) en entornos productivos internos sensibles.
