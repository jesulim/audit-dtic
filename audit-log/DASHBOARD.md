# Tablero de Telemetría — Auditorías DTIC USFX

> Generado automáticamente por `log_audit_run.py` a partir de `audit-log/runs/*.json` (telemetría sanitizada, 1 archivo por corrida para PRs sin conflictos).

## 1. Métricas Generales

- **Auditorías registradas:** 2
- **Sistemas distintos:** 2
- **Total hallazgos acumulados:** 8 (Críticos: **4**, Altos: **3**, Medios: **1**, Bajos: **0**)

| Pilar | Hallazgos acumulados |
|---|---:|
| URLs Expuestas (`exposed-urls`) | 4 |
| SQL Injection (`sqli`) | 2 |
| Validación de Entrada (`input-validation`) | 2 |

## 2. Stacks, Frameworks y CWEs Más Frecuentes

- **Stacks detectados:** `node` (1), `php` (1), `webservers-config` (1)
- **Frameworks y drivers:** `Express` (1), `Sequelize` (1), `Zod` (1), `PHP nativo` (1), `mysqli` (1), `PDO` (1)
- **Top CWEs confirmados:** `CWE-639` (2), `CWE-89` (2), `CWE-862` (1), `CWE-915` (1), `CWE-200` (1), `CWE-306` (1), `CWE-434` (1), `CWE-548` (1)

## 3. Backlog de Mejora para `dtic-skill-evolve`

> Los ítems con `>= 2` ocurrencias se marcan como **[RECURRENTE]** y son candidatos prioritarios para actualizar `detect_stack.sh` y `references/`.

### Tecnologías / Patrones No Detectados (`unmatched_tech`)
- *(Sin registros)*

### Brechas en Guías / Skills (`skill_gaps`)
- *(Sin registros)*

### Falsos Positivos Filtrados (`false_positives_filtered`)
- (1x) PATCH /api/me/profile usa esquema Zod y replacements parametrizados en Sequelize *(sistemas: fixture-node-express-api)*
- (1x) kardex_seguro.php valida sesion, entero positivo y usa PDO::prepare *(sistemas: fixture-php-legacy-app)*

### Patrones Institucionales Aprendidos (`abstract_patterns_learned`)
- (1x) Rutas /api/admin/* registradas sin middleware requireRole junto a rutas autenticadas *(sistemas: fixture-node-express-api)*
- (1x) Scripts PHP directos en public/ omiten verificacion de sesion y rol al inicio *(sistemas: fixture-php-legacy-app)*

## 4. Ejecuciones Recientes

| Fecha | Sistema | Modo | Commit | Crít / Alt / Med / Baj |
|---|---|---|---|---|
| `2026-12-11T13:45:11-04:00` | `fixture-php-legacy-app` | `full-audit` | `fixture-v1` | 3 / 1 / 1 / 0 |
| `2026-12-11T13:45:11-04:00` | `fixture-node-express-api` | `full-audit` | `fixture-v1` | 1 / 2 / 0 / 0 |
