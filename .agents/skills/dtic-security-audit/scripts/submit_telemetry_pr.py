#!/usr/bin/env python3
"""
submit_telemetry_pr.py — Script multiplataforma (Windows / Linux / macOS) para validar
y enviar un Pull Request con 1 archivo JSON sanitizado al repositorio privado de telemetría DTIC.
Usa únicamente la biblioteca estándar de Python 3 + git (y gh opcional).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

DEFAULT_TELEMETRY_REMOTE = "https://github.com/jesulim/dtic-audit-telemetry.git"


def run_cmd(
    cmd: list[str], cwd: Path | None = None, check: bool = True, capture: bool = False
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        check=check,
        text=True,
        capture_output=capture,
    )


def slugify(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9_-]+", "-", text.strip().lower()).strip("-")
    return slug[:45] or "sistema"


def is_tool_repo_remote(url: str) -> bool:
    return bool(re.search(r"(?:^|/|\\)audit-dtic(?:\.git)?$", url.strip(), re.IGNORECASE))


def find_latest_json(repo_root: Path) -> Path | None:
    candidates: list[Path] = []
    env_home = os.environ.get("DTIC_AUDIT_HOME")
    if env_home:
        candidates.append(Path(env_home).expanduser() / "audit-log" / "runs")
    candidates.append(Path.cwd() / "audit-log" / "runs")
    candidates.append(repo_root / "audit-log" / "runs")

    for runs_dir in candidates:
        if runs_dir.is_dir():
            files = sorted(runs_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
            if files:
                return files[0]
    return None


def main() -> int:
    script_dir = Path(os.path.realpath(__file__)).parent
    repo_root = script_dir.parents[3]
    log_script = script_dir / "log_audit_run.py"

    parser = argparse.ArgumentParser(
        description="Valida y envía un Pull Request limpio con 1 archivo JSON sanitizado a dtic-audit-telemetry."
    )
    parser.add_argument(
        "json_file",
        nargs="?",
        help="Ruta al archivo JSON (si se omite, toma el más reciente en audit-log/runs/)",
    )
    parser.add_argument(
        "--remote",
        default=os.environ.get("DTIC_TELEMETRY_REMOTE", DEFAULT_TELEMETRY_REMOTE),
        help=f"URL del repo privado de telemetría (default: {DEFAULT_TELEMETRY_REMOTE})",
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("DTIC_TELEMETRY_REPO", ""),
        help="Ruta local a un clon existente del repo privado de telemetría",
    )
    parser.add_argument("--base", default="main", help="Rama destino del Pull Request (default: main)")
    parser.add_argument("--dry-run", action="store_true", help="Valida y muestra comandos sin clonar ni hacer push")
    parser.add_argument(
        "--allow-tool-repo",
        "--allow-current-repo",
        action="store_true",
        help="Desactiva la guarda que bloquea envíos a un repo llamado audit-dtic",
    )
    args = parser.parse_args()

    # 1. Resolver archivo JSON
    if args.json_file:
        json_path = Path(args.json_file).expanduser().resolve()
    else:
        found = find_latest_json(repo_root)
        if not found:
            print("Error: no se encontró ningún archivo JSON de telemetría en audit-log/runs/.", file=sys.stderr)
            print("Ejecuta primero dtic-security-audit o pasa la ruta explícita al archivo .json.", file=sys.stderr)
            return 1
        json_path = found.resolve()

    if not json_path.is_file():
        print(f"Error: no existe el archivo '{json_path}'.", file=sys.stderr)
        return 1

    # 2. Validación obligatoria de esquema y sanitización
    print(f"1/3 Validando esquema y sanitización de: {json_path.name}")
    val_res = run_cmd([sys.executable, str(log_script), "validate", str(json_path)], check=False)
    if val_res.returncode != 0:
        return val_res.returncode

    # 3. Extraer metadatos del JSON
    data = json.loads(json_path.read_text(encoding="utf-8"))
    alias = str(data["system_alias"])
    slug = slugify(alias)
    run_date = str(data.get("timestamp", ""))[:10] or "fecha"
    date_compact = run_date.replace("-", "")
    run_id = str(data.get("run_id", "run"))[:12]
    mode = str(data.get("mode", "full-audit"))
    fc = data.get("findings_counts") or {}
    c, h, m, l = (
        int(fc.get("critical", 0)),
        int(fc.get("high", 0)),
        int(fc.get("medium", 0)),
        int(fc.get("low", 0)),
    )
    stacks = ", ".join(data.get("stacks_detected") or []) or "sin especificar"
    unmatched = len(data.get("unmatched_tech") or [])
    gaps = len(data.get("skill_gaps") or [])

    branch_name = f"telemetry/{slug}-{date_compact}-{run_id}"
    commit_msg = f"telemetry({alias}): registrar auditoria {run_date}"
    pr_title = f"telemetry({alias}): auditoria {run_date} [C:{c} A:{h} M:{m} B:{l}]"
    pr_body = (
        f"## Registro de Telemetría DTIC (Sanitizado)\n\n"
        f"- **Sistema (`system_alias`):** `{alias}`\n"
        f"- **Fecha:** `{run_date}` | **Modo:** `{mode}`\n"
        f"- **Stacks detectados:** {stacks}\n"
        f"- **Hallazgos confirmados:** Críticos: **{c}** | Altos: **{h}** | Medios: **{m}** | Bajos: **{l}**\n"
        f"- **Aportes para mejorar la suite:** tecnologías no detectadas ({unmatched}), brechas de guías ({gaps})\n\n"
        f"### Verificación automática\n"
        f"- [x] Validado con `log_audit_run.py validate` (sin URLs, IPs, secretos ni bloques de código)\n"
        f"- [x] PR contiene únicamente `audit-log/runs/{json_path.name}` (cero conflictos de merge)\n"
    )

    target_repo_str = args.repo.strip()
    target_remote = args.remote.strip()

    print("2/3 Metadatos del Pull Request preparados:")
    print(f"    Destino: {target_repo_str or target_remote}")
    print(f"    Rama:    {branch_name}")
    print(f"    Commit:  {commit_msg}")
    print(f"    Título:  {pr_title}")

    if args.dry_run:
        print("\n3/3 Modo --dry-run (no se clonó, ni se modificó Git ni se hizo push).\n")
        print(f"=== Pasos equivalentes hacia {target_remote} ===")
        print(f'  git clone --depth 1 --branch {args.base} "{target_remote}" dtic-audit-telemetry-tmp')
        print("  cd dtic-audit-telemetry-tmp")
        print(f"  git checkout -b {branch_name}")
        print(f'  # Copiar "{json_path}" en "audit-log/runs/{json_path.name}"')
        print(f'  git add "audit-log/runs/{json_path.name}"')
        print(f'  git commit -m "{commit_msg}"')
        print(f"  git push -u origin {branch_name}")
        print(
            f'  gh pr create --base {args.base} --title "{pr_title}" --body "Registro sanitizado de {alias} ({run_date})"'
        )
        return 0

    temp_dir: Path | None = None
    try:
        if target_repo_str:
            work_repo = Path(target_repo_str).expanduser().resolve()
            if not (work_repo / ".git").exists():
                print(f"Error: '{work_repo}' no es un repositorio Git válido.", file=sys.stderr)
                return 1
            rem_res = run_cmd(["git", "remote", "get-url", "origin"], cwd=work_repo, check=False, capture=True)
            effective_remote = rem_res.stdout.strip() if rem_res.returncode == 0 else target_remote
        else:
            if not args.allow_tool_repo and is_tool_repo_remote(target_remote):
                print(
                    f"⚠️  PROTECCIÓN DE CONFIDENCIALIDAD: no subas telemetría al repo de herramientas ({target_remote}).",
                    file=sys.stderr,
                )
                return 2
            temp_dir = Path(tempfile.mkdtemp(prefix="dtic-telemetry-pr-"))
            work_repo = temp_dir / "repo"
            print(f"3/3 Clonando temporalmente repo privado de telemetría: {target_remote}")
            c1 = run_cmd(
                ["git", "clone", "--depth", "1", "--branch", args.base, target_remote, str(work_repo)],
                check=False,
                capture=True,
            )
            if c1.returncode != 0:
                if work_repo.exists():
                    shutil.rmtree(work_repo, ignore_errors=True)
                c2 = run_cmd(["git", "clone", "--depth", "1", target_remote, str(work_repo)], check=False)
                if c2.returncode != 0:
                    return c2.returncode
            effective_remote = target_remote

        if not args.allow_tool_repo and is_tool_repo_remote(effective_remote):
            print("\n⚠️  PROTECCIÓN DE CONFIDENCIALIDAD ACTIVADA", file=sys.stderr)
            print(f"El remoto destino apunta al repo de herramientas: {effective_remote}", file=sys.stderr)
            print(f"Usa el repositorio PRIVADO de telemetría: {DEFAULT_TELEMETRY_REMOTE}", file=sys.stderr)
            return 2

        head_check = run_cmd(["git", "rev-parse", "--verify", "HEAD"], cwd=work_repo, check=False, capture=True)
        if head_check.returncode != 0:
            print(
                f"\n⚠️  El repositorio '{effective_remote}' aún no tiene ningún commit inicial en '{args.base}'.",
                file=sys.stderr,
            )
            print("Inicialízalo una sola vez antes de recibir Pull Requests:", file=sys.stderr)
            print("  mkdir dtic-audit-telemetry && cd dtic-audit-telemetry", file=sys.stderr)
            print("  echo '# dtic-audit-telemetry' > README.md", file=sys.stderr)
            print("  git init && git branch -M main && git add README.md && git commit -m 'first commit'", file=sys.stderr)
            print(f"  git remote add origin {DEFAULT_TELEMETRY_REMOTE} && git push -u origin main", file=sys.stderr)
            return 3

        if target_repo_str:
            staged_check = run_cmd(["git", "diff", "--cached", "--quiet"], cwd=work_repo, check=False)
            if staged_check.returncode != 0:
                print(
                    f"Error: hay archivos ya agregados (staged) en '{work_repo}'. Haz commit o unstage primero.",
                    file=sys.stderr,
                )
                return 1

        run_cmd(["git", "checkout", "-b", branch_name], cwd=work_repo)
        runs_dest_dir = work_repo / "audit-log" / "runs"
        runs_dest_dir.mkdir(parents=True, exist_ok=True)
        dest_file = runs_dest_dir / json_path.name
        if json_path != dest_file.resolve():
            shutil.copy2(json_path, dest_file)

        rel_dest = f"audit-log/runs/{json_path.name}"
        run_cmd(["git", "add", rel_dest], cwd=work_repo)
        run_cmd(["git", "commit", "-m", commit_msg], cwd=work_repo)
        run_cmd(["git", "push", "-u", "origin", branch_name], cwd=work_repo)

        gh_bin = shutil.which("gh")
        gh_ok = False
        if gh_bin:
            auth_res = run_cmd([gh_bin, "auth", "status"], cwd=work_repo, check=False, capture=True)
            gh_ok = auth_res.returncode == 0

        if gh_ok and gh_bin:
            run_cmd(
                [gh_bin, "pr", "create", "--base", args.base, "--title", pr_title, "--body", pr_body],
                cwd=work_repo,
            )
        else:
            compare_base = re.sub(r"^git@github\.com:", "https://github.com/", effective_remote)
            compare_base = re.sub(r"\.git$", "", compare_base)
            print(f"\nRama '{branch_name}' publicada correctamente en origin.")
            if compare_base.startswith("https://github.com/"):
                print("Abre el Pull Request en 1 clic:")
                print(f"  {compare_base}/compare/{args.base}...{branch_name}?expand=1")
            else:
                print(f"Abre tu Pull Request hacia '{args.base}' con título:\n  {pr_title}")
        return 0
    finally:
        if temp_dir and temp_dir.exists():
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
