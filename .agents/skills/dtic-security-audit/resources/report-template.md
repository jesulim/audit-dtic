# Informe de Auditoría de Seguridad de Repositorio — DTIC USFX

- **Sistema / Repositorio:** `<nombre_sistema>` (`<ruta_o_url_repo>`)
- **Commit / Rama auditada:** `<rama>` @ `<commit_sha>`
- **Fecha:** `<YYYY-MM-DD>`
- **Alcance:** Auditoría estática pasiva sobre código fuente (URLs expuestas, SQL Injection, Validación de datos de entrada)

---

## 1. Resumen Ejecutivo

- **Nivel de riesgo global:** `<🔴 CRÍTICO | 🟠 ALTO | 🟡 MODERADO | 🟢 CONTROLADO>`
- `<Resumen de 2 a 4 líneas con el estado general de seguridad, el riesgo predominante y las prioridades inmediatas de corrección.>`

### 🎯 Top 3 Prioridades para Corregir Hoy
1. **[DTIC-001]** `` `<archivo:línea>` `` — `<Qué riesgo existe y cómo cerrarlo en 1 línea>`
2. **[DTIC-002]** `` `<archivo:línea>` `` — `<...>`
3. **[DTIC-003]** `` `<archivo:línea>` `` — `<...>`

### Matriz de Hallazgos

| Severidad | URLs Expuestas | SQL Injection | Validación de Entrada | Total |
|---|---:|---:|---:|---:|
| **Crítico** | 0 | 0 | 0 | **0** |
| **Alto** | 0 | 0 | 0 | **0** |
| **Medio** | 0 | 0 | 0 | **0** |
| **Bajo** | 0 | 0 | 0 | **0** |
| **Total confirmados** | **0** | **0** | **0** | **0** |

---

## 2. Perfil Técnico Detectado (`dtic-repo-recon`)

- **Lenguajes / Frameworks:** `<...>`
- **Base de datos / ORM / Drivers:** `<...>`
- **Autenticación / Autorización detectada:** `<...>`
- **Validación de entrada detectada:** `<...>`
- **Configuración web / Infraestructura:** `<...>`
- **Carpetas de fotografías y documentación detectadas:** `<rutas detectadas, si están en webroot o fuera, y si tienen control de acceso>`
- **Fronteras de confianza y exclusiones:** `<...>`

---

## 3. Cobertura de Rutas y Módulos Revisados

| Ruta / Endpoint / Script | Método | Controlador / Archivo | Autenticación | Autorización / IDOR | Estado |
|---|---|---|---|---|---|
| `/ejemplo` | `GET` | `archivo:línea` | Sí / No | Sí / No | Revisado |

---

## 4. Detalle Técnico de Hallazgos Confirmados

> Ordenar de mayor a menor severidad (`Crítico` → `Alto` → `Medio` → `Bajo`).

### [DTIC-001] `<Título corto del hallazgo>`
- **Pilar:** `<URLs Expuestas | SQL Injection | Validación de Entrada>`
- **Severidad:** `<Crítico | Alto | Medio | Bajo>` | **Confianza:** `<Alta | Media>` | **CWE:** `CWE-XXX`
- **Ubicación:** `` `<archivo_relativo>:<línea>` ``
- **Flujo (`Origen → Destino`):** `<p. ej. $_GET['id_estudiante'] -> concatenación directa -> mysqli_query()>`
- **Evidencia en código:**
  ```text
  <fragmento exacto de código vulnerable con líneas>
  ```
- **Impacto:** `<qué puede leer, modificar o ejecutar un actor no autorizado>`
- **Remediación recomendada:**
  ```text
  <fragmento mínimo corregido listo para aplicar>
  ```

---

## 5. Puntos que Requieren Verificación de Despliegue

> Ítems cuya mitigación depende de Apache/Nginx/IIS, proxy inverso, variables de entorno o reglas fuera del repositorio. **No** reciben severidad confirmada hasta validarse con el equipo de infraestructura.

- **[VERIF-001]** `<archivo_o_ruta>` — `<Qué debe comprobar el responsable en el servidor desplegado>`

---

## 6. Plan de Mitigación Priorizado

1. **Inmediato (0–48 h — Críticos):** `<...>`
2. **Corto plazo (1 semana — Altos):** `<...>`
3. **Mantenimiento / Endurecimiento (Medios y Bajos):** `<...>`

---

## 7. Checklist de Verificación Post-Corrección (Para el Desarrollador)

> Comprobaciones concretas y seguras en entorno local o de pruebas para confirmar que los hallazgos críticos y altos quedaron efectivamente cerrados antes de re-auditar:

- [ ] `<Ej. Intentar acceder a /admin/export sin sesión en entorno local: debe devolver 401/403.>`
- [ ] `<Ej. Intentar descargar directo por URL una foto o documento de usuario (ej. /fotos/123.jpg) sin sesión: debe estar bloqueado o servirse solo vía controlador autenticado.>`
- [ ] `<Ej. Enviar un monto alterado en el body del formulario: el servidor debe recalcular el monto oficial desde la BD.>`
- [ ] `<Ej. Provocar un error controlado en un endpoint: la respuesta debe ser genérica sin stack trace ni mensaje SQL.>`
- [ ] `<Ej. Re-ejecutar dtic-security-audit con el mismo system_alias para registrar el cierre en la bitácora y el PDF institucional.>`
