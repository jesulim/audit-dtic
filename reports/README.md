# Directorio de Reportes Confidenciales (`reports/`)

Guarda aquí los informes completos de auditoría generados para cada sistema real de la **DTIC – USFX** usando la plantilla [`report-template.md`](../.agents/skills/dtic-security-audit/resources/report-template.md) (por ejemplo: `reports/sistema-kardex-2026-12-11.md`), así como los reportes ejecutivos consolidados en PDF generados con `./dtic-reporte-pdf` (`reports/informe-avance-institucional-dtic-YYYY-MM-DD.pdf`).

> **Nota de seguridad:** Los archivos `.md`, `.pdf` y `.json` dentro de `reports/` están excluidos de Git mediante `.gitignore` para evitar versionar rutas explotables, fragmentos vulnerables o detalles internos de los sistemas universitarios. La telemetría agregada y sanitizada para mejorar la suite se guarda por separado en `audit-log/`.
