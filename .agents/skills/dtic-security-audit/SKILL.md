---
name: dtic-security-audit
description: >-
  Orquestador principal de auditoría de seguridad estática para repositorios de la DTIC USFX.
  Ejecuta primero dtic-repo-recon y luego coordina dtic-audit-exposed-urls, dtic-audit-sqli y dtic-audit-input-validation
  generando un informe estandarizado y deduplicado. Úsala cuando se solicite una auditoría de seguridad completa de un sistema o repositorio.
---

# DTIC Security Audit — Orquestador de Auditoría de Repositorios

Punto de entrada único para auditar cualquier repositorio de la **DTIC – USFX** bajo un estándar uniforme. Integra el flujo multifase, verificación independiente y calibración de severidad extraídos de `security-audit`, `security-and-hardening` y `security-review`.

## Principios No Negociables

1. **Reconocimiento primero:** nunca auditar sin ejecutar `dtic-repo-recon` al inicio.
2. **Modo 100% pasivo sobre código fuente:** no contactar URLs en vivo, no usar credenciales reales ni generar exploits ofensivos.
3. **Evidencia verificada:** todo hallazgo confirmado requiere `Archivo:Línea`, flujo `Origen → Destino` y ausencia comprobada de mitigación en middlewares/validadores globales.
4. **Confidencialidad de secretos:** nunca transcribir valores reales de contraseñas, API keys o tokens encontrados en el repositorio; citar únicamente el nombre de la variable y `archivo:línea`.

---

## Flujo de Ejecución en 5 Fases

### Fase 1 — Reconocimiento y Perfilado (`dtic-repo-recon`)
1. Activa/aplica [dtic-repo-recon](../dtic-repo-recon/SKILL.md) ejecutando:
   ```bash
   bash .agents/skills/dtic-repo-recon/scripts/detect_stack.sh <ruta_del_repositorio>
   ```
2. Confirma por lectura rápida los actores/roles, middlewares globales, puntos de entrada HTTP y exclusiones legítimas (`tests/`, migraciones fuera de webroot).
3. Determina exactamente qué guías `references/<stack>.md` aplican al repositorio.

### Fase 2 — Auditoría Profunda por Pilares
Ejecuta las 3 skills especializadas (de forma secuencial en repositorios pequeños/medianos, o delegando en subagentes en paralelo en repositorios grandes entregando a cada uno el *Perfil del Repositorio*):

1. **Pilar 1 — URLs y Recursos Expuestos:** [dtic-audit-exposed-urls](../dtic-audit-exposed-urls/SKILL.md)
   - Inventario de rutas, endpoints sin auth/rol, IDOR, archivos sensibles y configs web.
2. **Pilar 2 — SQL Injection:** [dtic-audit-sqli](../dtic-audit-sqli/SKILL.md)
   - Drivers nativos, métodos raw de ORMs, `ORDER BY`/identificadores dinámicos y procedimientos almacenados.
3. **Pilar 3 — Validación de Datos de Entrada:** [dtic-audit-input-validation](../dtic-audit-input-validation/SKILL.md)
   - Validación en servidor, límites de paginación, Mass Assignment, subida de archivos/Path Traversal y sinks (XSS, Command Injection, Open Redirect, SSRF).

### Fase 3 — Verificación, Deduplicación y Calibración
Antes de escribir el informe final, re-lee cada línea citada y aplica estos filtros:
1. **Deduplicación:** si dos pilares detectan la misma causa raíz en la misma línea/endpoint, consolídalos en un solo hallazgo principal referenciando ambos impactos.
2. **Verificación de falsos positivos:** confirma que no exista un filtro global, `FormRequest`, DTO con `ValidationPipe` o parámetro `prepare()`/`bindings` que neutralice el vector. Si depende de un proxy/WAF externo no visible en el repo, muévelo a la sección **Puntos que Requieren Verificación de Despliegue**.
3. **Calibración de Severidad y Confianza:**

| Severidad | Criterio |
|---|---|
| **Crítico** | Actor no autenticado logra RCE, SQLi con lectura/modificación de BD, bypass total de autenticación o acceso administrativo sin sesión. |
| **Alto** | Usuario autenticado rompe control de autorización (IDOR masivo, escalada vertical), SQLi autenticado, subida arbitraria de archivos o XSS almacenado. |
| **Medio** | Riesgo con precondiciones acotadas: XSS reflejado, Path Traversal restringido, Mass Assignment en campos no críticos, CORS permisivo o debug activo. |
| **Bajo** | Exposición de metadatos internos no secretos, ausencia de límites de paginación sin impacto directo grave o mejoras de endurecimiento. |

### Fase 4 — Emisión del Reporte Estandarizado
Redacta el informe final siguiendo **estrictamente** la estructura de [resources/report-template.md](./resources/report-template.md). Si un pilar no arrojó hallazgos confirmados tras revisar el código aplicable, indícalo explícitamente sin inventar hallazgos de relleno. Si se guarda el reporte completo en disco para un sistema real de la DTIC, guárdalo dentro de `reports/<sistema>-<YYYY-MM-DD>.md` (carpeta ignorada en Git para proteger confidencialidad).

### Fase 5 — Registro Automático de Telemetría Sanitizada y Aviso de PR
Al finalizar la auditoría, registra una entrada resumida y **100% sanitizada** mediante [log_audit_run.py](./scripts/log_audit_run.py), que guarda **1 archivo JSON único** en `audit-log/runs/<fecha>_<alias>_<id>.json` (sin conflictos de merge entre integrantes del equipo):

```bash
python3 .agents/skills/dtic-security-audit/scripts/log_audit_run.py record --stdin <<'EOF'
{
  "system_alias": "<alias_sistema>",
  "commit_sha": "<commit_corto>",
  "mode": "full-audit",
  "pillars_executed": ["exposed-urls", "sqli", "input-validation"],
  "stacks_detected": ["php"],
  "frameworks_and_drivers": ["PHP nativo", "mysqli"],
  "unmatched_tech": [],
  "findings_counts": {
    "critical": 0, "high": 0, "medium": 0, "low": 0,
    "by_pillar": {"exposed-urls": 0, "sqli": 0, "input-validation": 0},
    "cwe_counts": {}
  },
  "abstract_patterns_learned": [],
  "false_positives_filtered": [],
  "skill_gaps": []
}
EOF
```

- **Regla estricta:** nunca incluyas URLs (`http://`/`https://`), IPs, credenciales, tokens ni fragmentos de código en el JSON; solo conteos, nombres abstractos de tecnologías no detectadas (`unmatched_tech`), falsos positivos filtrados y brechas (`skill_gaps`).
- Verifica que el comando termine con código `0`.
- **Aviso obligatorio al finalizar la auditoría:** incluye siempre al cierre de tu respuesta al desarrollador la ruta exacta del archivo `.json` generado y el comando listo para enviar su Pull Request al repositorio privado vinculado (`https://github.com/jesulim/dtic-audit-telemetry.git`) mediante [submit_telemetry_pr.sh](./scripts/submit_telemetry_pr.sh):
  ```bash
  # Desde audit-dtic:
  ./dtic-enviar-pr <ruta_al_archivo_json>
  # O desde cualquier proyecto donde instalaste la skill con npx skills add:
  bash .agents/skills/dtic-security-audit/scripts/submit_telemetry_pr.sh <ruta_al_archivo_json>
  # (agrega --dry-run para validar y previsualizar los pasos sin ejecutar push)
  ```
