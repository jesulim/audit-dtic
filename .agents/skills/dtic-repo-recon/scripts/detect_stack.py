#!/usr/bin/env python3
"""
dtic-repo-recon: Script determinista multiplataforma (Windows / Linux / macOS) y de solo lectura
para perfilar un repositorio antes de auditar seguridad.
Uso: python3 detect_stack.py [ruta_del_repositorio]
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

PRUNE_DIRS = {
    ".git", "node_modules", "vendor", "dist", "build", "target", "bin", "obj",
    ".next", ".nuxt", "venv", ".venv", "__pycache__", ".idea", ".vscode", "coverage",
}

TRACKED_EXTS = ["php", "js", "ts", "tsx", "jsx", "java", "cs", "py", "go", "rb", "sql", "vue", "html"]


def collect_files(root: Path) -> list[Path]:
    result: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNE_DIRS)
        for fn in sorted(filenames):
            result.append(Path(dirpath) / fn)
    return result


def rel_posix(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def read_text_safe(path: Path, max_bytes: int = 256_000) -> str:
    try:
        with path.open("rb") as fh:
            raw = fh.read(max_bytes)
        if b"\x00" in raw:
            return ""
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def search_files(files: list[Path], root: Path, pattern: str, limit: int = 10) -> list[str]:
    rx = re.compile(pattern)
    hits: list[str] = []
    for f in files:
        if f.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".ico", ".woff", ".woff2"}:
            continue
        txt = read_text_safe(f)
        if txt and rx.search(txt):
            hits.append(rel_posix(f, root))
            if len(hits) >= limit:
                break
    return hits


def main() -> int:
    target_arg = sys.argv[1] if len(sys.argv) > 1 else "."
    target = Path(target_arg).expanduser()
    if not target.is_dir():
        print(f"Error: el directorio '{target_arg}' no existe.", file=sys.stderr)
        return 1
    root = target.resolve()

    all_files = collect_files(root)
    rel_list = [rel_posix(f, root) for f in all_files]

    print("# Perfil del Repositorio\n")
    print(f"- **Ruta analizada:** `{root}`")
    if (root / ".git").exists():
        try:
            sha = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "--short", "HEAD"], text=True, stderr=subprocess.DEVNULL
            ).strip()
            br = subprocess.check_output(
                ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"], text=True, stderr=subprocess.DEVNULL
            ).strip()
            print(f"- **Git:** rama `{br}` @ `{sha}`")
        except Exception:
            pass
    print(f"- **Total archivos escaneados (sin vendor/build):** {len(all_files)}\n")

    # 1. Resumen de Lenguajes
    print("## 1. Resumen de Lenguajes\n")
    print("| Lenguaje / Extensión | Archivos |")
    print("|---|---:|")
    ext_counts: Counter[str] = Counter(f.suffix.lstrip(".").lower() for f in all_files if f.suffix)
    printed_any = False
    for ext in TRACKED_EXTS:
        c = ext_counts.get(ext, 0)
        if c > 0:
            print(f"| `.{ext}` | {c} |")
            printed_any = True
    if not printed_any:
        print("| (sin extensiones estándar detectadas) | 0 |")
    print("")

    # 2. Frameworks y Manifiestos
    print("## 2. Frameworks y Manifiestos Detectados\n")
    rec_php = ext_counts["php"] > 0
    rec_node = any(ext_counts[e] > 0 for e in ("js", "ts", "tsx", "jsx"))
    rec_java_dotnet = ext_counts["java"] > 0 or ext_counts["cs"] > 0
    rec_python = ext_counts["py"] > 0
    rec_webserver = False

    mf_rx = re.compile(
        r"(^|/)(composer\.json|package\.json|pom\.xml|build\.gradle(\.kts)?|requirements.*\.txt|pyproject\.toml|Pipfile|artisan|spark)$|\.(csproj|sln)$",
        re.IGNORECASE,
    )
    manifests = [rp for rp in rel_list if mf_rx.search(rp)]
    if manifests:
        for mf in manifests:
            txt = read_text_safe(root / mf).lower()
            tag = "Manifiesto"
            if mf.endswith("composer.json"):
                rec_php = True
                if "laravel/framework" in txt:
                    tag = "PHP / Laravel"
                elif "codeigniter" in txt:
                    tag = "PHP / CodeIgniter"
                elif "symfony/" in txt:
                    tag = "PHP / Symfony"
                elif "slim/slim" in txt:
                    tag = "PHP / Slim"
                else:
                    tag = "PHP (Composer)"
            elif mf.endswith("package.json"):
                rec_node = True
                parts = [
                    name
                    for key, name in [
                        ('"express"', "Express"),
                        ('"@nestjs/', "NestJS"),
                        ('"next"', "Next.js"),
                        ('"fastify"', "Fastify"),
                        ('"koa"', "Koa"),
                    ]
                    if key in txt
                ]
                tag = " ".join(parts) if parts else "Node.js / JS"
            elif mf.endswith("pom.xml") or "build.gradle" in mf:
                rec_java_dotnet = True
                tag = "Java / Spring Boot" if "spring-boot" in txt else ("Java / Jakarta EE" if "jakarta." in txt else "Java")
            elif mf.endswith((".csproj", ".sln")):
                rec_java_dotnet = True
                tag = ".NET / ASP.NET"
            elif any(k in mf for k in ("requirements", "pyproject.toml", "Pipfile")):
                rec_python = True
                parts = [name for key, name in [("django", "Django"), ("fastapi", "FastAPI"), ("flask", "Flask")] if key in txt]
                tag = " ".join(parts) if parts else "Python"
            elif mf.endswith("artisan"):
                rec_php = True
                tag = "Laravel CLI (artisan)"
            elif mf.endswith("spark"):
                rec_php = True
                tag = "CodeIgniter 4 CLI (spark)"
            print(f"- `{mf}` → **{tag}**")
    else:
        print("- No se encontraron manifiestos estándar (posible proyecto PHP/web nativo o legado).")
    if any(rp.endswith(("system/core/CodeIgniter.php", "application/config/routes.php")) for rp in rel_list):
        print("- Estructura detectada → **CodeIgniter 3 (legado)**")
        rec_php = True
    print("")

    # 3. Capa de Base de Datos / ORM / Drivers
    print("## 3. Capa de Base de Datos / ORM / Drivers\n")
    db_patterns = [
        ("PHP PDO", r"new\s+\\?PDO\b|->prepare\(|->query\("),
        ("PHP mysqli", r"mysqli_query|mysqli_connect|new\s+\\?mysqli\b"),
        ("Laravel DB / Eloquent", r"DB::raw|DB::select|whereRaw|orderByRaw|Eloquent|Illuminate\\Database"),
        ("CodeIgniter DB", r"\$this->db->|db_connect\("),
        ("Node Sequelize", r"sequelize\.query|require\(['\"]sequelize['\"]\)|from ['\"]sequelize['\"]"),
        ("Node Prisma", r"\$queryRaw|\$executeRaw|@prisma/client"),
        (
            "Node pg / mysql2 / knex / TypeORM",
            r"require\(['\"](pg|mysql2?|knex|typeorm)['\"]\)|from ['\"](pg|mysql2?|knex|typeorm)['\"]",
        ),
        (
            "Java JDBC / JPA / MyBatis",
            r"DriverManager|createStatement|prepareStatement|createNativeQuery|JdbcTemplate|@Query\(",
        ),
        (".NET SqlCommand / EF / Dapper", r"SqlCommand|FromSqlRaw|ExecuteSqlRaw|SqlConnection|Dapper"),
        (
            "Python SQLAlchemy / Django / psycopg2 / sqlite3",
            r"psycopg2|sqlite3|mysql\.connector|sqlalchemy|objects\.raw\(|cursor\.execute\(",
        ),
    ]
    db_found = False
    for label, pat in db_patterns:
        hits = search_files(all_files, root, pat, limit=5)
        if hits:
            db_found = True
            print(f"- **{label}**: `{', '.join(hits)}`")
    if not db_found:
        print("- No se detectaron drivers/ORMs obvios por patrón rápido (revisar manualmente).")
    print("")

    # 4. Superficie de Rutas
    print("## 4. Superficie de Rutas y Puntos de Entrada\n")
    route_rx = re.compile(
        r"(routes?/|controllers?/|handlers?/|endpoints?/|api/|public/|web\.php|api\.php|urls\.py|app\.js|server\.js|index\.php|router\.)",
        re.IGNORECASE,
    )
    route_files = [rp for rp in rel_list if route_rx.search(rp)][:30]
    if route_files:
        for rf in route_files:
            print(f"- `{rf}`")
    else:
        print("- No se detectaron rutas estándar; revisar archivos de entrada en la raíz o `public/`.")
    print("")

    # 5. Autenticación y Validación
    print("## 5. Mecanismos de Autenticación y Validación Detectados\n")
    auth_hits = search_files(
        all_files,
        root,
        r"session_start|\$_SESSION|Auth::|authMiddleware|authenticate|@PreAuthorize|@Secured|\[Authorize\]|login_required|Depends\(|passport|jsonwebtoken|jwt\.verify",
        limit=10,
    )
    val_hits = search_files(
        all_files,
        root,
        r"FormRequest|->validate\(|Validator::|zod|joi|yup|express-validator|class-validator|@Valid\b|FluentValidation|pydantic|BaseModel|filter_var|filter_input",
        limit=10,
    )
    if auth_hits:
        print("- **Autenticación / Sesión / Guards:**")
        for ah in auth_hits:
            print(f"  - `{ah}`")
    else:
        print("- **Autenticación / Sesión / Guards:** Sin indicadores comunes detectados (¡revisar control de acceso con prioridad!).")
    if val_hits:
        print("- **Validación de Entrada:**")
        for vh in val_hits:
            print(f"  - `{vh}`")
    else:
        print("- **Validación de Entrada:** Sin librerías o validadores formales detectados (¡revisar validación manual en controladores!).")
    print("")

    # 6. Configuración Web e Infraestructura
    print("## 6. Configuración de Servidor Web e Infraestructura\n")
    infra_rx = re.compile(
        r"(^|/)(\.htaccess|nginx.*\.conf|apache.*\.conf|httpd\.conf|web\.config|Dockerfile.*|docker-compose.*\.ya?ml|cors\..*)$",
        re.IGNORECASE,
    )
    infra_files = [rp for rp in rel_list if infra_rx.search(rp)]
    if infra_files:
        rec_webserver = True
        for inf in infra_files:
            print(f"- `{inf}`")
    else:
        print("- No se detectaron archivos de configuración web/infraestructura en el repositorio.")
    print("")

    # 7. Alertas Rápidas de Archivos Sensibles y Carpetas de Fotografías/Documentación
    print("## 7. Alertas Rápidas de Archivos Sensibles y Carpetas de Fotos/Documentación\n")
    sens_rx = re.compile(r"(^|/)\.env(\.[^/]*)?$|(\.(sql|bak|old|orig|dump|zip|tar\.gz|tgz))$|phpinfo", re.IGNORECASE)
    excl_rx = re.compile(r"\.env\.(example|sample|template)$|/migrations?/|/seeds?/", re.IGNORECASE)
    sens_files = [rp for rp in rel_list if sens_rx.search(rp) and not excl_rx.search(rp)][:25]
    if sens_files:
        for sf in sens_files:
            print(f"- ⚠️ `{sf}`")
    else:
        print("- Sin archivos sensibles evidentes (`.env` reales, backups `.sql`/`.zip`/`.bak`, `phpinfo`) detectados por nombre.")

    media_dir_rx = re.compile(
        r"^(fotos?|fotografias?|photos?|imagenes?|uploads?|documentos?|adjuntos?|archivos?|expedientes?|comprobantes?|certificados?|boletas?|files?|storage|media|avatars?|carnets?)$",
        re.IGNORECASE,
    )
    webroot_rx = re.compile(r"^(public|web|www|htdocs|static)/", re.IGNORECASE)
    media_exts = {".jpg", ".jpeg", ".png", ".webp", ".gif", ".pdf", ".doc", ".docx", ".xls", ".xlsx"}
    media_dirs: list[tuple[str, bool, int]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in PRUNE_DIRS)
        cur = Path(dirpath)
        if cur != root and media_dir_rx.match(cur.name):
            rp = rel_posix(cur, root)
            in_webroot = bool(webroot_rx.search(rp + "/"))
            file_cnt = sum(1 for fn in filenames if Path(fn).suffix.lower() in media_exts)
            media_dirs.append((rp, in_webroot, file_cnt))

    media_code_hits = search_files(
        all_files,
        root,
        r"(fotos?|fotografias?|documentos?|adjuntos?|expedientes?|comprobantes?|uploads?)/|storage/app/public|Storage::disk\(['\"]public['\"]\)|move_uploaded_file|UploadedFile|multer",
        limit=10,
    )

    print("\n### Carpetas de Fotografías / Documentación Detectadas")
    if media_dirs:
        for rp, in_webroot, fcnt in media_dirs[:20]:
            flag = " **[EN WEBROOT — revisar exposición directa]**" if in_webroot else " *(verificar si está fuera de webroot)*"
            extra = f" — ⚠️ {fcnt} archivo(s) de imagen/documento en el repo" if fcnt > 0 else ""
            print(f"- 📁 `{rp}/`{flag}{extra}")
    else:
        print("- No se detectaron directorios físicos de fotos/documentación en el árbol del repositorio.")
    if media_code_hits:
        print("- **Referencias en código a rutas de fotos/documentos/subidas:** " + ", ".join(f"`{h}`" for h in media_code_hits))
    print("")

    # 8. Referencias Recomendadas
    print("## 8. Referencias Recomendadas para Cargar\n")
    recs = []
    if rec_php:
        recs.append("php.md")
    if rec_node:
        recs.append("node.md")
    if rec_java_dotnet:
        recs.append("java-dotnet.md")
    if rec_python:
        recs.append("python.md")
    if recs:
        for r in recs:
            print(f"- `references/{r}`")
    else:
        print("- Cargar guías según revisión manual inicial de archivos fuente.")
    if rec_webserver:
        print("- `references/webservers-config.md` (solo para `dtic-audit-exposed-urls`)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
