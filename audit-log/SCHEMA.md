# Esquema de la Bitácora de Auditorías (`audit-log/runs.jsonl`)

La bitácora almacena **una línea JSON por cada ejecución** de la suite DTIC en `audit-log/runs.jsonl` y genera automáticamente el tablero resumido `audit-log/DASHBOARD.md`.

---

## Resolución de Ruta Centralizada

El script `log_audit_run.py` determina dónde escribir en este orden de prioridad:
1. `--log-dir <ruta>` (si se pasa explícitamente).
2. Variable de entorno `DTIC_AUDIT_HOME` → `<DTIC_AUDIT_HOME>/audit-log`.
3. Raíz del repositorio central `audit-dtic` resuelta desde la ubicación real del script (`<audit-dtic>/audit-log`), o `/home/jesulim/audit-dtic/audit-log` como respaldo.

De este modo, aunque copies o enlaces las skills a otros repositorios, si defines `DTIC_AUDIT_HOME=/ruta/a/audit-dtic` toda la telemetría se concentra en un único lugar.

---

## Estructura de Cada Registro en `runs.jsonl`

```json
{
  "timestamp": "2026-12-11T13:45:00-04:00",
  "system_alias": "siga-kardex",
  "commit_sha": "a1b2c3d",
  "mode": "full-audit",
  "pillars_executed": ["exposed-urls", "sqli", "input-validation"],
  "stacks_detected": ["php", "webservers-config"],
  "frameworks_and_drivers": ["PHP nativo", "mysqli", "PDO"],
  "unmatched_tech": ["Helper propio clsConexion.php con pg_query"],
  "findings_counts": {
    "critical": 1,
    "high": 2,
    "medium": 1,
    "low": 0,
    "by_pillar": {
      "exposed-urls": 2,
      "sqli": 1,
      "input-validation": 1
    },
    "cwe_counts": {
      "CWE-89": 1,
      "CWE-639": 1,
      "CWE-862": 1,
      "CWE-434": 1
    }
  },
  "abstract_patterns_learned": [
    "Scripts legacy en public/ omiten include de verificacion de sesion"
  ],
  "false_positives_filtered": [
    "Filtro global AuthUsfxFilter protege rutas bajo /academico/*"
  ],
  "skill_gaps": [
    "Agregar patrones de pg_query / pg_prepare en references/php.md"
  ]
}
```

---

## Reglas Estrictas de Sanitización (Guardrails)

`log_audit_run.py` **rechaza con error** cualquier registro que contenga:
- URLs completas (`http://`, `https://`) o direcciones IPv4.
- Secretos, tokens o llaves privadas (`-----BEGIN`, `sk-`, `ghp_`, `AKIA`, JWT `eyJ...`, `password=`, `secret=`, `api_key=`, `token=`, DSN `mysql://`, `postgres://`, etc.).
- Bloques de código cercados (```` ``` ````) o elementos de texto con más de **240 caracteres**.

> La bitácora registra **patrones abstractos, tecnologías no detectadas y estadísticas**, nunca credenciales ni fragmentos de código vulnerable.
