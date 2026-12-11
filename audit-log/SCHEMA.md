# Esquema de Telemetría de Auditorías (`audit-log/runs/*.json`)

Para permitir que varios desarrolladores de la **DTIC – USFX** trabajen en paralelo y envíen sus registros mediante **Pull Requests sin conflictos de merge**, cada auditoría guarda **un único archivo JSON individual** en:

```text
audit-log/runs/<YYYY-MM-DD>_<system_alias>_<run_id>.json
```

*(Nota: `log_audit_run.py` y `./dtic-reporte-pdf` mantienen soporte retrocompatible de lectura si existe un archivo legado `audit-log/runs.jsonl`.)*

---

## Flujo de Trabajo en Equipo (Pull Request)

Repositorio privado de telemetría vinculado por defecto: `https://github.com/jesulim/dtic-audit-telemetry.git` (sobrescribible con `DTIC_TELEMETRY_REMOTE` o `--remote`).

1. **Desarrollador:** termina `dtic-security-audit` → se crea `audit-log/runs/<fecha>_<alias>_<id>.json` → ejecuta:
   ```bash
   # Multiplataforma (Windows PowerShell/CMD, Linux, macOS) desde cualquier proyecto:
   python .agents/skills/dtic-security-audit/scripts/submit_telemetry_pr.py
   # O desde la raíz de audit-dtic (Linux/macOS):
   ./dtic-enviar-pr
   ```
   El comando valida el archivo, clona temporalmente `https://github.com/jesulim/dtic-audit-telemetry.git` (o usa `--repo <ruta_local>`), crea una rama `telemetry/...`, hace commit **únicamente** de ese `.json`, sube la rama y abre el Pull Request (o entrega el enlace directo en 1 clic).
2. **Mantenedor / Líder DTIC:** revisa los PRs en `dtic-audit-telemetry`, valida con `log_audit_run.py validate audit-log/runs/`, hace merge, regenera `DASHBOARD.md` (`log_audit_run.py dashboard`), emite el PDF institucional (`./dtic-reporte-pdf --log-dir ...`) y corre `dtic-skill-evolve` para publicar mejoras en `audit-dtic`.

---

## Resolución de Ruta Centralizada

El script `log_audit_run.py` determina dónde escribir en este orden de prioridad:
1. `--log-dir <ruta>` (si se pasa explícitamente).
2. Variable de entorno `DTIC_AUDIT_HOME` → `<DTIC_AUDIT_HOME>/audit-log`.
3. Raíz del repositorio central `audit-dtic` resuelta desde la ubicación real del script (`<audit-dtic>/audit-log`).

---

## Estructura de Cada Archivo `runs/*.json`

```json
{
  "run_id": "4a7d8df7",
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

Tanto `log_audit_run.py record` como `log_audit_run.py validate` **rechazan con error** cualquier archivo que contenga:
- URLs completas (`http://`, `https://`) o direcciones IPv4.
- Secretos, tokens o llaves privadas (`-----BEGIN`, `sk-`, `ghp_`, `AKIA`, JWT `eyJ...`, `password=`, `secret=`, `api_key=`, `token=`, DSN `mysql://`, `postgres://`, etc.).
- Bloques de código cercados (```` ``` ````) o elementos de texto con más de **240 caracteres**.
