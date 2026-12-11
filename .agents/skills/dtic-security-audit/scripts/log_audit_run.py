#!/usr/bin/env python3
"""
Logger determinista y agregador de bitácora para la Suite de Auditoría DTIC USFX.
Usa únicamente la biblioteca estándar de Python 3.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ALLOWED_MODES = {"full-audit", "pillar-audit", "recon-only"}
ALLOWED_PILLARS = {"exposed-urls", "sqli", "input-validation"}
MAX_ITEM_LEN = 240

FORBIDDEN_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("URL (http/https)", re.compile(r"https?://", re.IGNORECASE)),
    ("Dirección IPv4", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("Llave privada", re.compile(r"-----BEGIN\b")),
    ("Prefijo de token (sk-/ghp_/AKIA)", re.compile(r"\b(?:sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{10,}|AKIA[0-9A-Z]{12,})")),
    ("Token JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+")),
    ("DSN de base de datos/servicio", re.compile(r"(?:mysql|postgres|postgresql|mongodb|redis)://", re.IGNORECASE)),
    ("Asignación de credencial/secreto", re.compile(r"(?:password|passwd|secret|api_key|token)\s*[:=]", re.IGNORECASE)),
    ("Bloque de código cercado", re.compile(r"```")),
]


def resolve_log_dir(explicit_dir: str | None) -> Path:
    if explicit_dir:
        return Path(explicit_dir).expanduser().resolve()
    env_home = os.environ.get("DTIC_AUDIT_HOME")
    if env_home:
        return (Path(env_home).expanduser() / "audit-log").resolve()

    # Subir 4 niveles desde .agents/skills/dtic-security-audit/scripts/log_audit_run.py
    script_path = Path(os.path.realpath(__file__))
    repo_root = script_path.parents[4]
    candidate = repo_root / "audit-log"
    if (repo_root / ".agents" / "skills" / "dtic-security-audit").is_dir():
        return candidate

    fallback = Path("/home/jesulim/audit-dtic/audit-log")
    if fallback.parent.is_dir():
        return fallback
    return candidate


def check_forbidden_text(value: str, field_path: str) -> None:
    for label, pattern in FORBIDDEN_PATTERNS:
        if pattern.search(value):
            raise ValueError(
                f"Sanitización rechazada en '{field_path}': contiene {label} no permitido."
            )


def sanitize_value_tree(obj: Any, path: str = "root") -> None:
    if isinstance(obj, str):
        check_forbidden_text(obj, path)
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            sanitize_value_tree(item, f"{path}[{idx}]")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            check_forbidden_text(str(k), f"{path}.{k}")
            sanitize_value_tree(v, f"{path}.{k}")


def normalize_str_list(raw: Any, field: str, enforce_max_len: bool = False) -> list[str]:
    if raw is None:
        return []
    if not isinstance(raw, list):
        raise ValueError(f"El campo '{field}' debe ser una lista.")
    cleaned: list[str] = []
    seen: set[str] = set()
    for idx, item in enumerate(raw):
        if not isinstance(item, str):
            raise ValueError(f"El elemento '{field}[{idx}]' debe ser texto.")
        val = " ".join(item.strip().split())
        if not val:
            continue
        if enforce_max_len and len(val) > MAX_ITEM_LEN:
            raise ValueError(
                f"Sanitización rechazada en '{field}[{idx}]': excede {MAX_ITEM_LEN} caracteres ({len(val)})."
            )
        if val not in seen:
            seen.add(val)
            cleaned.append(val)
    return cleaned


def normalize_int(val: Any, field: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int) or val < 0:
        raise ValueError(f"El campo '{field}' debe ser un entero >= 0.")
    return val


def normalize_record(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict):
        raise ValueError("El registro de entrada debe ser un objeto JSON.")

    sanitize_value_tree(raw)

    system_alias = raw.get("system_alias")
    if not isinstance(system_alias, str) or not system_alias.strip():
        raise ValueError("El campo 'system_alias' es obligatorio y no puede estar vacío.")
    system_alias = system_alias.strip()
    if len(system_alias) > 100:
        raise ValueError("'system_alias' excede 100 caracteres.")

    timestamp = raw.get("timestamp")
    if timestamp is None or (isinstance(timestamp, str) and not timestamp.strip()):
        timestamp = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
    elif not isinstance(timestamp, str):
        raise ValueError("'timestamp' debe ser una cadena ISO-8601.")

    commit_sha = raw.get("commit_sha", "unknown")
    if not isinstance(commit_sha, str) or not commit_sha.strip():
        commit_sha = "unknown"
    commit_sha = commit_sha.strip()[:40]

    mode = raw.get("mode", "full-audit")
    if mode not in ALLOWED_MODES:
        raise ValueError(f"'mode' inválido ({mode}). Valores permitidos: {sorted(ALLOWED_MODES)}")

    pillars_executed = normalize_str_list(raw.get("pillars_executed", []), "pillars_executed")
    for p in pillars_executed:
        if p not in ALLOWED_PILLARS:
            raise ValueError(f"Pilar inválido '{p}'. Permitidos: {sorted(ALLOWED_PILLARS)}")

    stacks_detected = normalize_str_list(raw.get("stacks_detected", []), "stacks_detected", enforce_max_len=True)
    frameworks_and_drivers = normalize_str_list(
        raw.get("frameworks_and_drivers", []), "frameworks_and_drivers", enforce_max_len=True
    )
    unmatched_tech = normalize_str_list(raw.get("unmatched_tech", []), "unmatched_tech", enforce_max_len=True)
    abstract_patterns_learned = normalize_str_list(
        raw.get("abstract_patterns_learned", []), "abstract_patterns_learned", enforce_max_len=True
    )
    false_positives_filtered = normalize_str_list(
        raw.get("false_positives_filtered", []), "false_positives_filtered", enforce_max_len=True
    )
    skill_gaps = normalize_str_list(raw.get("skill_gaps", []), "skill_gaps", enforce_max_len=True)

    fc_raw = raw.get("findings_counts") or {}
    if not isinstance(fc_raw, dict):
        raise ValueError("'findings_counts' debe ser un objeto.")

    bp_raw = fc_raw.get("by_pillar") or {}
    if not isinstance(bp_raw, dict):
        raise ValueError("'findings_counts.by_pillar' debe ser un objeto.")
    by_pillar = {p: normalize_int(bp_raw.get(p, 0), f"findings_counts.by_pillar.{p}") for p in sorted(ALLOWED_PILLARS)}

    cwe_raw = fc_raw.get("cwe_counts") or {}
    if not isinstance(cwe_raw, dict):
        raise ValueError("'findings_counts.cwe_counts' debe ser un objeto.")
    cwe_counts: dict[str, int] = {}
    for k, v in cwe_raw.items():
        if not isinstance(k, str) or not re.match(r"^CWE-\d+$", k.strip()):
            raise ValueError(f"Identificador CWE inválido: '{k}' (esperado formato CWE-XXX).")
        cwe_counts[k.strip()] = normalize_int(v, f"findings_counts.cwe_counts.{k}")

    findings_counts = {
        "critical": normalize_int(fc_raw.get("critical", 0), "findings_counts.critical"),
        "high": normalize_int(fc_raw.get("high", 0), "findings_counts.high"),
        "medium": normalize_int(fc_raw.get("medium", 0), "findings_counts.medium"),
        "low": normalize_int(fc_raw.get("low", 0), "findings_counts.low"),
        "by_pillar": by_pillar,
        "cwe_counts": dict(sorted(cwe_counts.items())),
    }

    return {
        "timestamp": timestamp,
        "system_alias": system_alias,
        "commit_sha": commit_sha,
        "mode": mode,
        "pillars_executed": pillars_executed,
        "stacks_detected": stacks_detected,
        "frameworks_and_drivers": frameworks_and_drivers,
        "unmatched_tech": unmatched_tech,
        "findings_counts": findings_counts,
        "abstract_patterns_learned": abstract_patterns_learned,
        "false_positives_filtered": false_positives_filtered,
        "skill_gaps": skill_gaps,
    }


def load_runs(runs_file: Path) -> list[dict[str, Any]]:
    if not runs_file.is_file():
        return []
    records: list[dict[str, Any]] = []
    with runs_file.open("r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                records.append(json.loads(stripped))
            except json.JSONDecodeError as exc:
                raise ValueError(f"Línea {lineno} inválida en {runs_file}: {exc}") from exc
    return records


def build_candidates_summary(runs: list[dict[str, Any]], min_occ: int, include_singletons: bool) -> dict[str, Any]:
    categories = [
        "unmatched_tech",
        "skill_gaps",
        "false_positives_filtered",
        "abstract_patterns_learned",
    ]
    threshold = 1 if include_singletons else min_occ
    result: dict[str, list[dict[str, Any]]] = {}

    for cat in categories:
        counts: Counter[str] = Counter()
        systems_map: dict[str, set[str]] = defaultdict(set)
        for r in runs:
            sys_name = r.get("system_alias", "desconocido")
            for item in r.get(cat, []):
                counts[item] += 1
                systems_map[item].add(sys_name)

        entries = []
        for item, count in counts.most_common():
            distinct_systems = sorted(systems_map[item])
            if len(distinct_systems) >= threshold or count >= threshold:
                entries.append(
                    {
                        "item": item,
                        "occurrences": count,
                        "systems": distinct_systems,
                        "recurring": len(distinct_systems) >= 2 or count >= 2,
                    }
                )
        result[cat] = entries

    return {
        "total_runs": len(runs),
        "unique_systems": len({r.get("system_alias") for r in runs if r.get("system_alias")}),
        "min_occurrences": threshold,
        "categories": result,
    }


def generate_dashboard(log_dir: Path) -> Path:
    runs_file = log_dir / "runs.jsonl"
    dashboard_file = log_dir / "DASHBOARD.md"
    log_dir.mkdir(parents=True, exist_ok=True)
    runs = load_runs(runs_file)

    total_runs = len(runs)
    unique_systems = sorted({r.get("system_alias", "") for r in runs if r.get("system_alias")})

    sev_totals = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0})
    pillar_totals = Counter({"exposed-urls": 0, "sqli": 0, "input-validation": 0})
    stack_counts: Counter[str] = Counter()
    fw_counts: Counter[str] = Counter()
    cwe_counts: Counter[str] = Counter()

    for r in runs:
        fc = r.get("findings_counts", {})
        for sev in ("critical", "high", "medium", "low"):
            sev_totals[sev] += int(fc.get(sev, 0))
        bp = fc.get("by_pillar", {})
        for p in ("exposed-urls", "sqli", "input-validation"):
            pillar_totals[p] += int(bp.get(p, 0))
        for cwe, cnt in (fc.get("cwe_counts") or {}).items():
            cwe_counts[cwe] += int(cnt)
        for st in r.get("stacks_detected", []):
            stack_counts[st] += 1
        for fw in r.get("frameworks_and_drivers", []):
            fw_counts[fw] += 1

    total_findings = sum(sev_totals.values())
    cand = build_candidates_summary(runs, min_occ=2, include_singletons=True)

    lines: list[str] = [
        "# Tablero de Bitácora — Auditorías DTIC USFX",
        "",
        "> Generado automáticamente por `log_audit_run.py` a partir de `audit-log/runs.jsonl` (telemetría sanitizada).",
        "",
        "## 1. Métricas Generales",
        "",
        f"- **Auditorías registradas:** {total_runs}",
        f"- **Sistemas distintos:** {len(unique_systems)}",
        f"- **Total hallazgos confirmados:** {total_findings} "
        f"(Críticos: **{sev_totals['critical']}**, Altos: **{sev_totals['high']}**, "
        f"Medios: **{sev_totals['medium']}**, Bajos: **{sev_totals['low']}**)",
        "",
        "| Pilar | Hallazgos acumulados |",
        "|---|---:|",
        f"| URLs Expuestas (`exposed-urls`) | {pillar_totals['exposed-urls']} |",
        f"| SQL Injection (`sqli`) | {pillar_totals['sqli']} |",
        f"| Validación de Entrada (`input-validation`) | {pillar_totals['input-validation']} |",
        "",
        "## 2. Stacks, Frameworks y CWEs Más Frecuentes",
        "",
    ]

    if stack_counts:
        lines.append("- **Stacks detectados:** " + ", ".join(f"`{k}` ({v})" for k, v in stack_counts.most_common(10)))
    else:
        lines.append("- **Stacks detectados:** Sin datos aún.")

    if fw_counts:
        lines.append("- **Frameworks y drivers:** " + ", ".join(f"`{k}` ({v})" for k, v in fw_counts.most_common(12)))
    else:
        lines.append("- **Frameworks y drivers:** Sin datos aún.")

    if cwe_counts:
        lines.append("- **Top CWEs confirmados:** " + ", ".join(f"`{k}` ({v})" for k, v in cwe_counts.most_common(10)))
    else:
        lines.append("- **Top CWEs confirmados:** Sin datos aún.")

    lines.extend([
        "",
        "## 3. Backlog de Mejora para `dtic-skill-evolve`",
        "",
        "> Los ítems con `>= 2` ocurrencias se marcan como **[RECURRENTE]** y son candidatos prioritarios para actualizar `detect_stack.sh` y `references/`.",
        "",
    ])

    cat_titles = {
        "unmatched_tech": "Tecnologías / Patrones No Detectados (`unmatched_tech`)",
        "skill_gaps": "Brechas en Guías / Skills (`skill_gaps`)",
        "false_positives_filtered": "Falsos Positivos Filtrados (`false_positives_filtered`)",
        "abstract_patterns_learned": "Patrones Institucionales Aprendidos (`abstract_patterns_learned`)",
    }

    for key, title in cat_titles.items():
        lines.append(f"### {title}")
        items = cand["categories"][key]
        if not items:
            lines.append("- *(Sin registros)*")
        else:
            for entry in items:
                tag = " **[RECURRENTE]**" if entry["recurring"] else ""
                sys_list = ", ".join(entry["systems"])
                lines.append(f"- ({entry['occurrences']}x){tag} {entry['item']} *(sistemas: {sys_list})*")
        lines.append("")

    lines.extend([
        "## 4. Ejecuciones Recientes",
        "",
        "| Fecha | Sistema | Modo | Commit | Crít / Alt / Med / Baj |",
        "|---|---|---|---|---|",
    ])
    for r in reversed(runs[-15:]):
        fc = r.get("findings_counts", {})
        counts_str = f"{fc.get('critical', 0)} / {fc.get('high', 0)} / {fc.get('medium', 0)} / {fc.get('low', 0)}"
        lines.append(
            f"| `{r.get('timestamp', '')}` | `{r.get('system_alias', '')}` | `{r.get('mode', '')}` | "
            f"`{r.get('commit_sha', 'unknown')}` | {counts_str} |"
        )
    if not runs:
        lines.append("| *(sin ejecuciones)* | - | - | - | - |")

    dashboard_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dashboard_file


def cmd_record(args: argparse.Namespace) -> int:
    if args.stdin:
        raw_text = sys.stdin.read()
    elif args.file:
        raw_text = Path(args.file).read_text(encoding="utf-8")
    elif args.json:
        raw_text = args.json
    else:
        print("Error: usa --stdin, --file o --json para proveer el registro.", file=sys.stderr)
        return 1

    try:
        raw_obj = json.loads(raw_text)
        record = normalize_record(raw_obj)
    except (json.JSONDecodeError, ValueError) as exc:
        print(f"Error de validación/sanitización: {exc}", file=sys.stderr)
        return 1

    log_dir = resolve_log_dir(args.log_dir)
    log_dir.mkdir(parents=True, exist_ok=True)
    runs_file = log_dir / "runs.jsonl"

    with runs_file.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n")

    dashboard_file = generate_dashboard(log_dir)
    print(f"Registro guardado en {runs_file} y tablero actualizado en {dashboard_file}.")
    return 0


def cmd_dashboard(args: argparse.Namespace) -> int:
    log_dir = resolve_log_dir(args.log_dir)
    dashboard_file = generate_dashboard(log_dir)
    print(f"Tablero generado en {dashboard_file}.")
    return 0


def cmd_candidates(args: argparse.Namespace) -> int:
    log_dir = resolve_log_dir(args.log_dir)
    runs = load_runs(log_dir / "runs.jsonl")
    summary = build_candidates_summary(runs, min_occ=args.min_occurrences, include_singletons=args.include_singletons)

    if args.format == "json":
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    print(f"# Candidatos de Mejora DTIC (`{log_dir / 'runs.jsonl'}`)")
    print(f"- Ejecuciones totales: {summary['total_runs']} | Sistemas únicos: {summary['unique_systems']} | Umbral mínimo: {summary['min_occurrences']}")
    print("")
    for cat, entries in summary["categories"].items():
        print(f"## {cat}")
        if not entries:
            print("- *(sin candidatos bajo este umbral)*")
        else:
            for e in entries:
                tag = " [RECURRENTE]" if e["recurring"] else ""
                print(f"- ({e['occurrences']}x){tag} {e['item']} — sistemas: {', '.join(e['systems'])}")
        print("")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Bitácora sanitizada de auditorías DTIC USFX")
    sub = parser.add_subparsers(dest="command", required=True)

    p_rec = sub.add_parser("record", help="Valida, sanitiza y registra una corrida en runs.jsonl")
    p_rec.add_argument("--log-dir", help="Directorio destino de la bitácora")
    src = p_rec.add_mutually_exclusive_group(required=True)
    src.add_argument("--stdin", action="store_true", help="Leer JSON desde stdin")
    src.add_argument("--file", help="Leer JSON desde archivo")
    src.add_argument("--json", help="Cadena JSON directa")

    p_dash = sub.add_parser("dashboard", help="Regenera DASHBOARD.md desde runs.jsonl")
    p_dash.add_argument("--log-dir", help="Directorio de la bitácora")

    p_cand = sub.add_parser("candidates", help="Lista candidatos agregados para dtic-skill-evolve")
    p_cand.add_argument("--log-dir", help="Directorio de la bitácora")
    p_cand.add_argument("--min-occurrences", type=int, default=2, help="Ocurrencias mínimas (default: 2)")
    p_cand.add_argument("--include-singletons", action="store_true", help="Incluir ítems con 1 ocurrencia")
    p_cand.add_argument("--format", choices=["md", "json"], default="md", help="Formato de salida")

    args = parser.parse_args()
    if args.command == "record":
        return cmd_record(args)
    if args.command == "dashboard":
        return cmd_dashboard(args)
    if args.command == "candidates":
        return cmd_candidates(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
