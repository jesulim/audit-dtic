---
name: dtic-incident-docs
description: >-
  Skill independiente (fuera del flujo estándar de dtic-security-audit) para documentar incidentes de seguridad,
  analizar logs forenses (app.log, access.log, error.log, evidencia_filtrada.txt), revisar cambios sospechosos en Git
  y redactar el informe formal de incidente y contención (con soporte dedicado para PHP/Yii2 + SQL Server).
  Úsala SOLO cuando el usuario la invoque explícitamente para documentar un incidente o analizar logs forenses.
---

# DTIC Incident Docs — Documentación Forense de Incidentes y Logs (Skill Independiente)

Skill **autónoma y bajo demanda**, basada en el repositorio institucional [`gitlab.usfx.bo/mendoza.jose/code-skills.git`](https://gitlab.usfx.bo/mendoza.jose/code-skills.git) (`auditoria-logs`, `auditoria-yii2` y `seguridad-yii2`).

> **Importante:** Esta skill **NO** forma parte del flujo automático de `dtic-security-audit` ni escribe en la telemetría de `audit-log/runs/`. Se ejecuta **únicamente** cuando se solicita de forma explícita documentar un incidente, analizar logs forenses o generar documentación técnica post-incidente.

## Modo 100% Pasivo y Defensivo

- Analiza únicamente copias locales de logs (`./forense_logs`, `evidencia_filtrada.txt`), salidas de estado de Git (`cambios_git.txt`) y código fuente local.
- **Nunca** imprimas valores reales de contraseñas, tokens o llaves privadas en la documentación; cita solo el nombre de la variable y `archivo:línea`.
- **Nunca** modifiques los archivos de evidencia originales ni el código del sistema sin autorización explícita.

---

## Flujo de Documentación Forense

### Paso 1: Preparar o verificar evidencia disponible (solo lectura)
Comprueba qué insumos proporcionó el usuario en el directorio de trabajo:
- Carpeta de logs descomprimidos (ej. `./forense_logs` con `access.log`, `error.log`, `app.log`) o archivo prefiltrado `evidencia_filtrada.txt`.
- Archivo `cambios_git.txt` (o salida de `git status --short` / `git diff --stat`) para detectar archivos alterados o añadidos fuera de control de versiones.
- Si los logs superan ~500 KB o ~3,000 líneas, sugiere al usuario generar `evidencia_filtrada.txt` filtrando patrones de error/ataque antes de analizarlos:
  ```bash
  grep -rnE "\[error\]|\[warning\]|SQLSTATE|UNION|SELECT|xp_cmdshell|WAITFOR|eval\(|base64|Forbidden|Unauthorized|Exception" ./runtime/logs/app.log ./api/runtime/logs/app.log* > evidencia_filtrada.txt
  ```

### Paso 2: Analizar Logs y Reconstruir Cronología
Inspecciona los logs buscando:
- Intentos de **SQL Injection** (`UNION SELECT`, `WAITFOR DELAY`, `xp_cmdshell`, errores `SQLSTATE`), **RCE / subida arbitraria** (`POST` con `.php`, `.phtml`, `.phar`) y **accesos no autorizados** (`401`, `403`, `404`, `500` provocados o `200` anómalos en rutas administrativas o `api/`).
- IPs recurrentes, fechas/horas exactas, endpoints tocados y si hubo indicios de éxito.

### Paso 3: Verificar Integridad en Git (Indicadores de Compromiso)
Revisa `cambios_git.txt` (o `git status --short`) inspeccionando archivos modificados (`M`) o no rastreados (`??`), especialmente en `web/`, `public/`, `runtime/` o `uploads/`:
- Posibles *webshells* o puertas traseras (`eval(base64_decode(...))`, `system($_GET[...])`, `shell_exec`, `passthru`, código ofuscado).
- Archivos residuales o de prueba expuestos (`*back.php`, `*test.php`, `pruebas.php`, copias de controladores en `views/`).

### Paso 4: Correlacionar con el Código Fuente Afectado
Inspecciona únicamente los controladores, modelos y archivos de configuración asociados a las rutas detectadas en los logs:
- Si el proyecto usa **PHP / Yii2 + SQL Server**, carga [references/yii2-sqlserver.md](./references/yii2-sqlserver.md) para verificar `createCommand`, `behaviors()`, `UploadedFile`, `load()` + `save(false)`, `YII_DEBUG` y estabilidad PHP 8.x.
- En otros stacks, verifica consultas SQL sin parametrizar, control de acceso/IDOR, asignación masiva, subida de archivos y modo debug activo.

### Paso 5: Generar la Documentación Formal del Incidente
Guarda el documento en `reports/incidente-<sistema>-<YYYY-MM-DD>.md` (carpeta excluida de Git por `.gitignore`) y muestra el resumen directamente en el chat con esta estructura clara (accesible también para perfiles en aprendizaje):

```markdown
# Documentación de Incidente de Seguridad — <sistema>

- **Fecha del informe:** <YYYY-MM-DD>
- **Evidencia analizada:** <logs / evidencia_filtrada.txt / cambios_git.txt / módulos revisados>

## 1. Resumen Ejecutivo del Incidente
- Qué ocurrió, cuándo, por qué superficie entraron (web principal o `api/`) y alcance observado.

## 2. Cronología Reconstruida (Logs)
| Fecha / Hora | IP Origen | Ruta / Controlador | Patrón / Evento | Código HTTP / Resultado |
|---|---|---|---|---|

## 3. Indicadores de Compromiso y Cambios en Git
- Archivos sospechosos, modificados (`M`) o no rastreados (`??`), posibles *webshells* o archivos residuales.

## 4. Vulnerabilidades Raíz en el Código Fuente
Para cada hallazgo:
- **Severidad:** Crítico / Alto / Medio / Bajo
- **Ubicación:** `archivo:línea`
- **Explicación clara del fallo:** por qué ocurrió y qué permitió.
- **Código corregido:** solución nativa lista para aplicar.

## 5. Plan de Contención Inmediata y Prevención
1. Acciones inmediatas antes de volver a poner el sistema en línea (rotar credenciales, retirar archivos sospechosos, desactivar debug).
2. Correcciones prioritarias en código y verificación posterior.
```
