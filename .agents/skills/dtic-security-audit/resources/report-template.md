# Informe de Auditoría de Seguridad de Repositorio — DTIC USFX

- **Sistema / Repositorio:** `<nombre_sistema>` (`<ruta_o_url_repo>`)
- **Commit / Rama auditada:** `<rama>` @ `<commit_sha>`
- **Fecha:** `<YYYY-MM-DD>`
- **Alcance:** Auditoría estática pasiva sobre código fuente (URLs expuestas, SQL Injection, Validación de datos de entrada)

---

## 1. Resumen Ejecutivo

`<Resumen de 3 a 5 líneas con el estado general de seguridad, el riesgo predominante y las prioridades inmediatas de corrección.>`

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
