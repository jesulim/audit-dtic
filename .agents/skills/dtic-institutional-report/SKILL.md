---
name: dtic-institutional-report
description: >-
  Genera un reporte consolidado de avance institucional en PDF a partir de la telemetría sanitizada (audit-log/runs/*.json) para la DTIC USFX.
  Úsala cuando el usuario pida un reporte institucional, informe ejecutivo consolidado, avance global de sistemas o exportar el estado de auditorías a PDF.
---

# DTIC Institutional Report — Reporte Consolidado de Avance en PDF

Genera un documento PDF ejecutivo en formato A4 con el avance consolidado de todos los sistemas auditados de la **DTIC – USFX** a partir de los archivos sanitizados en `audit-log/runs/*.json` (esquema en [`audit-log/SCHEMA.md`](../../../audit-log/SCHEMA.md), sin exponer secretos, URLs ni código fuente sensible).

## Ejecución Rápida (Comando Directo)

Desde la raíz del proyecto ejecuta:

```bash
./dtic-reporte-pdf
```

O invoca directamente el generador [generate_institutional_pdf.py](./scripts/generate_institutional_pdf.py):

```bash
python3 .agents/skills/dtic-institutional-report/scripts/generate_institutional_pdf.py
```

Por defecto guarda el PDF en `reports/informe-avance-institucional-dtic-<YYYY-MM-DD>.pdf` (excluido de Git por `.gitignore`).

## Filtros y Opciones Disponibles

| Opción | Descripción | Ejemplo |
|---|---|---|
| `-o`, `--output` | Ruta personalizada del PDF | `./dtic-reporte-pdf -o reports/corte-diciembre.pdf` |
| `--since` | Incluir corridas desde fecha (`YYYY-MM-DD`) | `./dtic-reporte-pdf --since 2026-12-01` |
| `--until` | Incluir corridas hasta fecha (`YYYY-MM-DD`) | `./dtic-reporte-pdf --until 2026-12-31` |
| `--system` | Filtrar uno o varios `system_alias` | `./dtic-reporte-pdf --system siga-kardex,portal-docente` |
| `--subtitle` | Subtítulo de corte en portada | `./dtic-reporte-pdf --subtitle "Corte Ejecutivo Q4"` |
| `--log-dir` | Ruta explícita del directorio de bitácora | `./dtic-reporte-pdf --log-dir /ruta/audit-log` |

## Contenido del PDF Generado

1. **Encabezado institucional DTIC – USFX** con alcance, fecha de emisión y clasificación sanitizada.
2. **Resumen Ejecutivo (KPIs):** sistemas auditados, semáforo de riesgo global, hallazgos vigentes (`Crítico / Alto / Medio / Bajo`) y mitigación neta en re-auditorías.
3. **Gráficos vectoriales:** distribución por severidad y por los 3 pilares prioritarios (URLs Expuestas, SQL Injection, Validación de Entrada).
4. **Tabla consolidada por sistema:** stack detectado, número de corridas, última fecha, desglose `C/A/M/B`, tendencia Antes vs. Después y badge de riesgo.
5. **Top CWEs, cobertura tecnológica y plan de acción priorizado.**

## Verificación Tras Generar

Comprueba que el archivo PDF sea válido y entrega al usuario la ruta exacta generada:

```bash
pdfinfo <ruta_del_pdf>
```
