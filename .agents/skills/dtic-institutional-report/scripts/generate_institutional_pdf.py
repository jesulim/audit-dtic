#!/usr/bin/env python3
"""
Generador vectorial de Informe Consolidado de Avance Institucional en PDF (A4)
a partir de la bitácora sanitizada `audit-log/runs.jsonl`.
Usa Pycairo + PangoCairo (100% offline, biblioteca estándar + cairo/gi).
"""

from __future__ import annotations

import argparse
import json
import math
import os
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import cairo
import gi

gi.require_version("Pango", "1.0")
gi.require_version("PangoCairo", "1.0")
from gi.repository import Pango, PangoCairo  # noqa: E402

PAGE_W = 595.28
PAGE_H = 841.89
MARGIN_X = 40.0
MARGIN_TOP = 38.0
MARGIN_BOTTOM = 44.0
CONTENT_W = PAGE_W - 2 * MARGIN_X
CONTENT_BOTTOM = PAGE_H - MARGIN_BOTTOM

FONT_FAMILY = "Noto Sans"

CWE_DESCRIPTIONS: dict[str, str] = {
    "CWE-89": "Inyección SQL (SQL Injection)",
    "CWE-639": "Control de acceso por ID manipulable (IDOR)",
    "CWE-862": "Falta de autorización en endpoint",
    "CWE-306": "Falta de autenticación en función crítica",
    "CWE-434": "Subida irrestricta de archivos peligrosos",
    "CWE-22": "Recorrido de rutas (Path Traversal)",
    "CWE-915": "Modificación masiva de atributos (Mass Assignment)",
    "CWE-200": "Exposición de información/archivos sensibles",
    "CWE-548": "Exposición mediante listado de directorios",
    "CWE-79": "Cross-Site Scripting (XSS)",
    "CWE-78": "Inyección de comandos del sistema operativo",
    "CWE-20": "Validación insuficiente de datos de entrada",
    "CWE-601": "Redirección abierta a sitios no confiables",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
    "CWE-770": "Asignación de recursos sin límites / paginación",
}

RISK_STYLES: dict[str, tuple[tuple[float, float, float], tuple[float, float, float]]] = {
    "CRÍTICO": ((0.725, 0.110, 0.110), (0.996, 0.886, 0.886)),
    "ALTO": ((0.761, 0.255, 0.047), (1.000, 0.929, 0.835)),
    "MODERADO": ((0.706, 0.325, 0.035), (0.996, 0.953, 0.780)),
    "CONTROLADO": ((0.082, 0.502, 0.239), (0.863, 0.988, 0.906)),
    "SIN AUDITORÍA": ((0.278, 0.333, 0.412), (0.945, 0.961, 0.976)),
}


def hex_rgb(hex_color: str) -> tuple[float, float, float]:
    h = hex_color.lstrip("#")
    return tuple(int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))  # type: ignore[return-value]


NAVY_DARK = hex_rgb("#0F172A")
SLATE_700 = hex_rgb("#334155")
SLATE_500 = hex_rgb("#64748B")
SLATE_200 = hex_rgb("#E2E8F0")
SLATE_100 = hex_rgb("#F1F5F9")
SLATE_50 = hex_rgb("#F8FAFC")
USFX_CRIMSON = hex_rgb("#991B1B")
USFX_GOLD = hex_rgb("#D97706")
WHITE = (1.0, 1.0, 1.0)


def resolve_repo_root() -> Path:
    script_path = Path(os.path.realpath(__file__))
    candidate = script_path.parents[4]
    if (candidate / ".agents" / "skills").is_dir():
        return candidate
    fallback = Path("/home/jesulim/audit-dtic")
    if fallback.is_dir():
        return fallback
    return Path.cwd()


def resolve_log_dir(explicit_dir: str | None, repo_root: Path) -> Path:
    if explicit_dir:
        return Path(explicit_dir).expanduser().resolve()
    env_home = os.environ.get("DTIC_AUDIT_HOME")
    if env_home:
        return (Path(env_home).expanduser() / "audit-log").resolve()
    return repo_root / "audit-log"


def resolve_output_path(explicit_out: str | None, repo_root: Path) -> Path:
    if explicit_out:
        return Path(explicit_out).expanduser().resolve()
    today = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d")
    return repo_root / "reports" / f"informe-avance-institucional-dtic-{today}.pdf"


def load_runs(log_dir: Path) -> list[dict[str, Any]]:
    """Carga 1-archivo-por-corrida en `runs/*.json` y (retrocompatible) `runs.jsonl`."""
    items: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, ...]] = set()

    def _add(rec: dict[str, Any]) -> None:
        rid = str(rec.get("run_id", "")).strip()
        key = (
            ("id", rid)
            if rid
            else ("ts", str(rec.get("timestamp", "")), str(rec.get("system_alias", "")), str(rec.get("mode", "")))
        )
        if key not in seen_keys:
            seen_keys.add(key)
            items.append(rec)

    runs_subdir = log_dir / "runs"
    if runs_subdir.is_dir():
        for jf in sorted(runs_subdir.glob("*.json")):
            try:
                obj = json.loads(jf.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                raise ValueError(f"JSON inválido en {jf}: {exc}") from exc
            if isinstance(obj, dict):
                _add(obj)

    runs_file = log_dir / "runs.jsonl"
    if runs_file.is_file():
        with runs_file.open("r", encoding="utf-8") as fh:
            for lineno, line in enumerate(fh, start=1):
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"Línea {lineno} inválida en {runs_file}: {exc}") from exc
                if isinstance(obj, dict):
                    _add(obj)
    return items


def classify_risk(critical: int, high: int, medium: int, has_audit: bool = True) -> str:
    if not has_audit:
        return "SIN AUDITORÍA"
    if critical > 0:
        return "CRÍTICO"
    if high > 0:
        return "ALTO"
    if medium > 0:
        return "MODERADO"
    return "CONTROLADO"


def total_findings_of(run: dict[str, Any]) -> int:
    fc = run.get("findings_counts") or {}
    return sum(int(fc.get(k, 0)) for k in ("critical", "high", "medium", "low"))


def aggregate_data(
    runs: list[dict[str, Any]],
    since: str | None,
    until: str | None,
    systems_filter: set[str],
) -> dict[str, Any]:
    filtered: list[dict[str, Any]] = []
    for r in runs:
        ts = str(r.get("timestamp", ""))
        date_part = ts[:10]
        if since and date_part and date_part < since:
            continue
        if until and date_part and date_part > until:
            continue
        alias = str(r.get("system_alias", "")).strip()
        if systems_filter and alias not in systems_filter:
            continue
        filtered.append(r)

    filtered.sort(key=lambda x: str(x.get("timestamp", "")))

    by_system: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for r in filtered:
        by_system[str(r.get("system_alias", "sin-alias"))].append(r)

    system_rows: list[dict[str, Any]] = []
    active_sev = Counter({"critical": 0, "high": 0, "medium": 0, "low": 0})
    active_pillars = Counter({"exposed-urls": 0, "sqli": 0, "input-validation": 0})
    active_cwes: Counter[str] = Counter()
    stack_counts: Counter[str] = Counter()
    fw_counts: Counter[str] = Counter()
    pattern_counts: Counter[str] = Counter()
    gap_counts: Counter[str] = Counter()

    reaudited_count = 0
    net_closed = 0

    for alias, sys_runs in sorted(by_system.items()):
        audit_runs = [r for r in sys_runs if r.get("mode", "full-audit") in ("full-audit", "pillar-audit")]
        latest_any = sys_runs[-1]
        latest_audit = audit_runs[-1] if audit_runs else None

        if latest_audit:
            fc = latest_audit.get("findings_counts") or {}
            c = int(fc.get("critical", 0))
            h = int(fc.get("high", 0))
            m = int(fc.get("medium", 0))
            l = int(fc.get("low", 0))
            active_sev["critical"] += c
            active_sev["high"] += h
            active_sev["medium"] += m
            active_sev["low"] += l

            bp = fc.get("by_pillar") or {}
            for p in ("exposed-urls", "sqli", "input-validation"):
                active_pillars[p] += int(bp.get(p, 0))
            for cwe, cnt in (fc.get("cwe_counts") or {}).items():
                active_cwes[cwe] += int(cnt)

            if len(audit_runs) >= 2:
                reaudited_count += 1
                delta = total_findings_of(audit_runs[-1]) - total_findings_of(audit_runs[0])
                if delta < 0:
                    trend = f"{delta} cerrados"
                    net_closed += -delta
                elif delta > 0:
                    trend = f"+{delta} nuevos"
                else:
                    trend = "Sin cambio"
            else:
                trend = "Línea base"
            risk = classify_risk(c, h, m, has_audit=True)
        else:
            c = h = m = l = 0
            trend = "Solo recon"
            risk = classify_risk(0, 0, 0, has_audit=False)

        stacks = sorted({st for r in sys_runs for st in (r.get("stacks_detected") or [])})
        fws = sorted({fw for r in sys_runs for fw in (r.get("frameworks_and_drivers") or [])})
        for st in stacks:
            stack_counts[st] += 1
        for fw in fws:
            fw_counts[fw] += 1

        for r in sys_runs:
            for pat in r.get("abstract_patterns_learned") or []:
                pattern_counts[pat] += 1
            for gap in r.get("skill_gaps") or []:
                gap_counts[gap] += 1

        system_rows.append(
            {
                "alias": alias,
                "stacks": ", ".join(stacks) if stacks else "-",
                "runs_count": len(sys_runs),
                "last_date": str(latest_any.get("timestamp", ""))[:10] or "-",
                "c": c,
                "h": h,
                "m": m,
                "l": l,
                "trend": trend,
                "risk": risk,
            }
        )

    risk_order = {"CRÍTICO": 0, "ALTO": 1, "MODERADO": 2, "CONTROLADO": 3, "SIN AUDITORÍA": 4}
    system_rows.sort(key=lambda r: (risk_order.get(r["risk"], 9), -(r["c"] * 100 + r["h"] * 10 + r["m"]), r["alias"]))

    global_risk = classify_risk(
        active_sev["critical"],
        active_sev["high"],
        active_sev["medium"],
        has_audit=any(r["risk"] != "SIN AUDITORÍA" for r in system_rows),
    )

    return {
        "total_runs": len(filtered),
        "unique_systems": len(by_system),
        "global_risk": global_risk,
        "active_sev": active_sev,
        "active_total": sum(active_sev.values()),
        "active_pillars": active_pillars,
        "active_cwes": active_cwes,
        "reaudited_count": reaudited_count,
        "net_closed": net_closed,
        "system_rows": system_rows,
        "stack_counts": stack_counts,
        "fw_counts": fw_counts,
        "pattern_counts": pattern_counts,
        "gap_counts": gap_counts,
    }


def make_layout(
    ctx: cairo.Context,
    text: str,
    size_pt: float,
    bold: bool = False,
    width_pt: float | None = None,
    wrap: bool = True,
    ellipsize: bool = False,
    align: Pango.Alignment = Pango.Alignment.LEFT,
) -> Pango.Layout:
    layout = PangoCairo.create_layout(ctx)
    desc = Pango.FontDescription()
    desc.set_family(FONT_FAMILY)
    desc.set_size(int(size_pt * Pango.SCALE))
    desc.set_weight(Pango.Weight.BOLD if bold else Pango.Weight.NORMAL)
    layout.set_font_description(desc)
    layout.set_text(text, -1)
    layout.set_alignment(align)
    if width_pt is not None:
        layout.set_width(int(width_pt * Pango.SCALE))
        if wrap:
            layout.set_wrap(Pango.WrapMode.WORD_CHAR)
        if ellipsize:
            layout.set_ellipsize(Pango.EllipsizeMode.END)
    return layout


def layout_height(layout: Pango.Layout) -> float:
    _, logical = layout.get_extents()
    return logical.height / Pango.SCALE


def layout_width(layout: Pango.Layout) -> float:
    _, logical = layout.get_extents()
    return logical.width / Pango.SCALE


def draw_rounded_rect(
    ctx: cairo.Context, x: float, y: float, w: float, h: float, r: float
) -> None:
    r = min(r, w / 2.0, h / 2.0)
    ctx.new_sub_path()
    ctx.arc(x + w - r, y + r, r, -math.pi / 2, 0)
    ctx.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
    ctx.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
    ctx.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
    ctx.close_path()


class ReportCanvas:
    """Motor de paginación vectorial en 2 pasadas con RecordingSurface."""

    def __init__(self, subtitle: str, scope_label: str, generated_at: str) -> None:
        self.subtitle = subtitle
        self.scope_label = scope_label
        self.generated_at = generated_at
        self.pages: list[cairo.RecordingSurface] = []
        self.ctx: cairo.Context | None = None
        self.y = MARGIN_TOP
        self.new_page(first=True)

    def new_page(self, first: bool = False) -> None:
        surf = cairo.RecordingSurface(
            cairo.CONTENT_COLOR_ALPHA, cairo.Rectangle(0, 0, PAGE_W, PAGE_H)
        )
        ctx = cairo.Context(surf)
        self.pages.append(surf)
        self.ctx = ctx
        if first:
            self._draw_cover_header()
        else:
            self._draw_continuation_header()

    def ensure_space(self, needed_h: float) -> bool:
        if self.y + needed_h > CONTENT_BOTTOM:
            self.new_page(first=False)
            return True
        return False

    def _draw_cover_header(self) -> None:
        assert self.ctx is not None
        ctx = self.ctx
        banner_h = 126.0
        # Fondo institucional oscuro
        ctx.set_source_rgb(*NAVY_DARK)
        ctx.rectangle(0, 0, PAGE_W, banner_h)
        ctx.fill()

        # Franja superior USFX (carmesí + dorado)
        ctx.set_source_rgb(*USFX_CRIMSON)
        ctx.rectangle(0, 0, PAGE_W * 0.72, 5.5)
        ctx.fill()
        ctx.set_source_rgb(*USFX_GOLD)
        ctx.rectangle(PAGE_W * 0.72, 0, PAGE_W * 0.28, 5.5)
        ctx.fill()

        # Textos institucionales
        ctx.set_source_rgb(0.80, 0.85, 0.92)
        l_univ = make_layout(
            ctx,
            "UNIVERSIDAD MAYOR, REAL Y PONTIFICIA DE SAN FRANCISCO XAVIER DE CHUQUISACA",
            7.5,
            bold=True,
            width_pt=CONTENT_W,
        )
        ctx.move_to(MARGIN_X, 14)
        PangoCairo.show_layout(ctx, l_univ)

        ctx.set_source_rgb(0.98, 0.75, 0.28)
        l_dtic = make_layout(
            ctx,
            "Dirección de Tecnologías de la Información y Comunicación (DTIC)",
            8.8,
            bold=True,
            width_pt=CONTENT_W,
        )
        ctx.move_to(MARGIN_X, 27)
        PangoCairo.show_layout(ctx, l_dtic)

        ctx.set_source_rgb(*WHITE)
        l_title = make_layout(
            ctx,
            "Informe Consolidado de Avance Institucional — Auditoría de Seguridad",
            13.0,
            bold=True,
            width_pt=CONTENT_W,
        )
        ctx.move_to(MARGIN_X, 46)
        PangoCairo.show_layout(ctx, l_title)

        # Banda de metadatos inferior dentro del banner
        ctx.set_source_rgb(0.118, 0.161, 0.231)
        ctx.rectangle(0, 96, PAGE_W, 30)
        ctx.fill()

        meta_left = f"Emisión: {self.generated_at}   |   Alcance: {self.scope_label}"
        if self.subtitle:
            meta_left = f"{self.subtitle}   |   {meta_left}"
        ctx.set_source_rgb(0.84, 0.88, 0.94)
        l_meta = make_layout(ctx, meta_left, 7.5, width_pt=CONTENT_W - 165, ellipsize=True)
        ctx.move_to(MARGIN_X, 105)
        PangoCairo.show_layout(ctx, l_meta)

        # Pill de clasificación sanitizada
        pill_text = "USO INTERNO — SANITIZADO"
        draw_rounded_rect(ctx, PAGE_W - MARGIN_X - 152, 102, 152, 18, 4)
        ctx.set_source_rgb(0.18, 0.24, 0.34)
        ctx.fill()
        ctx.set_source_rgb(0.95, 0.97, 1.0)
        l_pill = make_layout(ctx, pill_text, 7.2, bold=True, width_pt=152, align=Pango.Alignment.CENTER)
        ctx.move_to(PAGE_W - MARGIN_X - 152, 106)
        PangoCairo.show_layout(ctx, l_pill)

        self.y = banner_h + 16.0

    def _draw_continuation_header(self) -> None:
        assert self.ctx is not None
        ctx = self.ctx
        ctx.set_source_rgb(*USFX_CRIMSON)
        ctx.rectangle(MARGIN_X, 22, 24, 2.5)
        ctx.fill()
        ctx.set_source_rgb(*SLATE_500)
        l_hdr = make_layout(
            ctx,
            "DTIC – USFX  |  Informe Consolidado de Avance Institucional (Auditoría Estática)",
            8.0,
            bold=True,
            width_pt=CONTENT_W - 32,
        )
        ctx.move_to(MARGIN_X + 32, 18)
        PangoCairo.show_layout(ctx, l_hdr)
        ctx.set_source_rgb(*SLATE_200)
        ctx.set_line_width(0.8)
        ctx.move_to(MARGIN_X, 34)
        ctx.line_to(PAGE_W - MARGIN_X, 34)
        ctx.stroke()
        self.y = 46.0

    def draw_section_title(self, title: str, min_body_h: float = 40.0) -> None:
        self.ensure_space(28.0 + min_body_h)
        assert self.ctx is not None
        ctx = self.ctx
        ctx.set_source_rgb(*USFX_CRIMSON)
        ctx.rectangle(MARGIN_X, self.y + 2, 4, 14)
        ctx.fill()
        ctx.set_source_rgb(*NAVY_DARK)
        l_sec = make_layout(ctx, title, 11.2, bold=True, width_pt=CONTENT_W - 12)
        ctx.move_to(MARGIN_X + 10, self.y)
        PangoCairo.show_layout(ctx, l_sec)
        self.y += layout_height(l_sec) + 8.0

    def write_pdf(self, output_path: Path) -> int:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        pdf = cairo.PDFSurface(str(output_path), PAGE_W, PAGE_H)
        total_pages = len(self.pages)
        for idx, rec_surf in enumerate(self.pages, start=1):
            pctx = cairo.Context(pdf)
            pctx.set_source_surface(rec_surf, 0, 0)
            pctx.paint()

            # Pie de página institucional con numeración exacta
            pctx.set_source_rgb(*SLATE_200)
            pctx.set_line_width(0.6)
            pctx.move_to(MARGIN_X, PAGE_H - 30)
            pctx.line_to(PAGE_W - MARGIN_X, PAGE_H - 30)
            pctx.stroke()

            pctx.set_source_rgb(*SLATE_500)
            l_left = make_layout(
                pctx,
                "Fuente: audit-log/runs/*.json (telemetría sanitizada sin credenciales, IPs ni código)",
                7.2,
                width_pt=CONTENT_W - 90,
            )
            pctx.move_to(MARGIN_X, PAGE_H - 24)
            PangoCairo.show_layout(pctx, l_left)

            l_right = make_layout(
                pctx,
                f"Página {idx} de {total_pages}",
                7.5,
                bold=True,
                width_pt=90,
                align=Pango.Alignment.RIGHT,
            )
            pctx.move_to(PAGE_W - MARGIN_X - 90, PAGE_H - 24)
            PangoCairo.show_layout(pctx, l_right)
            pdf.show_page()
        pdf.finish()
        return total_pages


def render_kpi_cards(rc: ReportCanvas, data: dict[str, Any]) -> None:
    rc.ensure_space(76)
    assert rc.ctx is not None
    ctx = rc.ctx

    gap = 10.0
    card_w = (CONTENT_W - 3 * gap) / 4.0
    card_h = 66.0
    y0 = rc.y

    sev = data["active_sev"]
    risk = data["global_risk"]
    risk_fg, risk_bg = RISK_STYLES.get(risk, RISK_STYLES["SIN AUDITORÍA"])

    if data["reaudited_count"] > 0:
        mit_val = f"{data['net_closed']} cerrados"
        mit_sub = f"En {data['reaudited_count']} re-auditoría(s)"
    else:
        mit_val = "Línea base"
        mit_sub = "Sin re-auditorías aún"

    cards = [
        ("SISTEMAS AUDITADOS", str(data["unique_systems"]), f"{data['total_runs']} corrida(s) totales", NAVY_DARK, SLATE_50),
        ("RIESGO GLOBAL", risk, "Última auditoría activa", risk_fg, risk_bg),
        (
            "HALLAZGOS VIGENTES",
            str(data["active_total"]),
            f"C:{sev['critical']}  A:{sev['high']}  M:{sev['medium']}  B:{sev['low']}",
            NAVY_DARK,
            SLATE_50,
        ),
        ("MITIGACIÓN NETA", mit_val, mit_sub, hex_rgb("#1E3A8A"), SLATE_50),
    ]

    for idx, (label, value, sub, accent, bg) in enumerate(cards):
        x = MARGIN_X + idx * (card_w + gap)
        draw_rounded_rect(ctx, x, y0, card_w, card_h, 5)
        ctx.set_source_rgb(*bg)
        ctx.fill_preserve()
        ctx.set_source_rgb(*SLATE_200)
        ctx.set_line_width(0.8)
        ctx.stroke()

        # Barra superior de acento en tarjeta
        ctx.set_source_rgb(*accent)
        ctx.rectangle(x + 8, y0, card_w - 16, 3.0)
        ctx.fill()

        ctx.set_source_rgb(*SLATE_500)
        l_lbl = make_layout(ctx, label, 6.7, bold=True, width_pt=card_w - 16)
        ctx.move_to(x + 8, y0 + 9)
        PangoCairo.show_layout(ctx, l_lbl)

        ctx.set_source_rgb(*accent)
        val_size = 11.0 if len(value) > 7 else 15.0
        l_val = make_layout(ctx, value, val_size, bold=True, width_pt=card_w - 16, ellipsize=True)
        ctx.move_to(x + 8, y0 + 24)
        PangoCairo.show_layout(ctx, l_val)

        ctx.set_source_rgb(*SLATE_700)
        l_sub = make_layout(ctx, sub, 6.7, width_pt=card_w - 16, ellipsize=True)
        ctx.move_to(x + 8, y0 + 47)
        PangoCairo.show_layout(ctx, l_sub)

    rc.y += card_h + 16.0


def render_bar_charts(rc: ReportCanvas, data: dict[str, Any]) -> None:
    rc.ensure_space(130)
    assert rc.ctx is not None
    ctx = rc.ctx

    box_gap = 14.0
    box_w = (CONTENT_W - box_gap) / 2.0
    box_h = 114.0
    y0 = rc.y

    sev = data["active_sev"]
    pil = data["active_pillars"]

    sev_items = [
        ("Crítico", int(sev["critical"]), hex_rgb("#B91C1C")),
        ("Alto", int(sev["high"]), hex_rgb("#C2410C")),
        ("Medio", int(sev["medium"]), hex_rgb("#D97706")),
        ("Bajo", int(sev["low"]), hex_rgb("#2563EB")),
    ]
    pil_items = [
        ("URLs Expuestas", int(pil["exposed-urls"]), hex_rgb("#0F766E")),
        ("SQL Injection", int(pil["sqli"]), hex_rgb("#991B1B")),
        ("Validación Entrada", int(pil["input-validation"]), hex_rgb("#1D4ED8")),
    ]

    panels = [
        (MARGIN_X, "Distribución por Severidad", sev_items, data["active_total"]),
        (MARGIN_X + box_w + box_gap, "Distribución por Pilar DTIC", pil_items, sum(pil.values())),
    ]

    for px, ptitle, items, denom in panels:
        draw_rounded_rect(ctx, px, y0, box_w, box_h, 5)
        ctx.set_source_rgb(*WHITE)
        ctx.fill_preserve()
        ctx.set_source_rgb(*SLATE_200)
        ctx.set_line_width(0.8)
        ctx.stroke()

        ctx.set_source_rgb(*NAVY_DARK)
        l_pt = make_layout(ctx, ptitle, 8.8, bold=True, width_pt=box_w - 20)
        ctx.move_to(px + 10, y0 + 8)
        PangoCairo.show_layout(ctx, l_pt)

        max_val = max([v for _, v, _ in items] + [1])
        label_w = 100.0
        val_w = 48.0
        bar_max_w = box_w - 24.0 - label_w - val_w
        row_y = y0 + 30.0
        row_step = 20.0

        for label, val, color in items:
            ctx.set_source_rgb(*SLATE_700)
            l_lbl = make_layout(ctx, label, 7.8, width_pt=label_w - 4, ellipsize=True)
            ctx.move_to(px + 10, row_y + 1)
            PangoCairo.show_layout(ctx, l_lbl)

            bar_x = px + 10 + label_w
            draw_rounded_rect(ctx, bar_x, row_y + 2, bar_max_w, 10, 3)
            ctx.set_source_rgb(*SLATE_100)
            ctx.fill()

            fill_w = (val / max_val) * bar_max_w if val > 0 else 0.0
            if fill_w > 0:
                draw_rounded_rect(ctx, bar_x, row_y + 2, max(fill_w, 6.0), 10, 3)
                ctx.set_source_rgb(*color)
                ctx.fill()

            pct = round((val / denom) * 100) if denom > 0 else 0
            ctx.set_source_rgb(*NAVY_DARK)
            l_val = make_layout(ctx, f"{val} ({pct}%)", 7.4, bold=True, width_pt=val_w, align=Pango.Alignment.RIGHT)
            ctx.move_to(px + box_w - 10 - val_w, row_y + 1)
            PangoCairo.show_layout(ctx, l_val)

            row_y += row_step

    rc.y += box_h + 16.0


def draw_system_table_header(rc: ReportCanvas, cols: list[tuple[str, float, Pango.Alignment]]) -> None:
    assert rc.ctx is not None
    ctx = rc.ctx
    hdr_h = 22.0
    ctx.set_source_rgb(*NAVY_DARK)
    ctx.rectangle(MARGIN_X, rc.y, CONTENT_W, hdr_h)
    ctx.fill()

    x = MARGIN_X + 6
    for title, w, align in cols:
        ctx.set_source_rgb(*WHITE)
        l_col = make_layout(ctx, title, 7.5, bold=True, width_pt=w - 6, align=align, ellipsize=True)
        ctx.move_to(x, rc.y + 5)
        PangoCairo.show_layout(ctx, l_col)
        x += w
    rc.y += hdr_h


def render_systems_table(rc: ReportCanvas, data: dict[str, Any]) -> None:
    cols: list[tuple[str, float, Pango.Alignment]] = [
        ("Sistema", 132.0, Pango.Alignment.LEFT),
        ("Stack", 85.0, Pango.Alignment.LEFT),
        ("Corr.", 36.0, Pango.Alignment.CENTER),
        ("Últ. Fecha", 64.0, Pango.Alignment.CENTER),
        ("C / A / M / B", 68.0, Pango.Alignment.CENTER),
        ("Tendencia", 62.0, Pango.Alignment.CENTER),
        ("Riesgo", 68.28, Pango.Alignment.CENTER),
    ]

    rows = data["system_rows"]
    if not rows:
        rc.ensure_space(36)
        assert rc.ctx is not None
        draw_rounded_rect(rc.ctx, MARGIN_X, rc.y, CONTENT_W, 30, 4)
        rc.ctx.set_source_rgb(*SLATE_50)
        rc.ctx.fill_preserve()
        rc.ctx.set_source_rgb(*SLATE_200)
        rc.ctx.stroke()
        rc.ctx.set_source_rgb(*SLATE_500)
        l_empty = make_layout(
            rc.ctx,
            "No hay auditorías registradas para los filtros seleccionados.",
            8.5,
            width_pt=CONTENT_W - 20,
        )
        rc.ctx.move_to(MARGIN_X + 10, rc.y + 8)
        PangoCairo.show_layout(rc.ctx, l_empty)
        rc.y += 40.0
        return

    rc.ensure_space(48)
    draw_system_table_header(rc, cols)

    for idx, row in enumerate(rows):
        assert rc.ctx is not None
        # Medir altura necesaria por wrapping en Sistema y Stack
        l_sys = make_layout(rc.ctx, row["alias"], 7.8, bold=True, width_pt=cols[0][1] - 6)
        l_stk = make_layout(rc.ctx, row["stacks"], 7.4, width_pt=cols[1][1] - 6)
        row_h = max(22.0, layout_height(l_sys) + 10.0, layout_height(l_stk) + 10.0)

        if rc.ensure_space(row_h):
            draw_system_table_header(rc, cols)
        assert rc.ctx is not None
        ctx = rc.ctx

        bg = WHITE if idx % 2 == 0 else SLATE_50
        ctx.set_source_rgb(*bg)
        ctx.rectangle(MARGIN_X, rc.y, CONTENT_W, row_h)
        ctx.fill()
        ctx.set_source_rgb(*SLATE_200)
        ctx.set_line_width(0.5)
        ctx.move_to(MARGIN_X, rc.y + row_h)
        ctx.line_to(PAGE_W - MARGIN_X, rc.y + row_h)
        ctx.stroke()

        x = MARGIN_X + 6
        ctx.set_source_rgb(*NAVY_DARK)
        ctx.move_to(x, rc.y + 5)
        PangoCairo.show_layout(ctx, l_sys)
        x += cols[0][1]

        ctx.set_source_rgb(*SLATE_700)
        ctx.move_to(x, rc.y + 5)
        PangoCairo.show_layout(ctx, l_stk)
        x += cols[1][1]

        cells = [
            (str(row["runs_count"]), cols[2][1], cols[2][2]),
            (row["last_date"], cols[3][1], cols[3][2]),
            (f"{row['c']} / {row['h']} / {row['m']} / {row['l']}", cols[4][1], cols[4][2]),
            (row["trend"], cols[5][1], cols[5][2]),
        ]
        for txt, w, al in cells:
            ctx.set_source_rgb(*SLATE_700)
            l_cell = make_layout(ctx, txt, 7.5, width_pt=w - 6, align=al, ellipsize=True)
            ctx.move_to(x, rc.y + 5)
            PangoCairo.show_layout(ctx, l_cell)
            x += w

        # Pill de riesgo
        risk_fg, risk_bg = RISK_STYLES.get(row["risk"], RISK_STYLES["SIN AUDITORÍA"])
        pill_w = cols[6][1] - 10
        pill_x = x + 2
        pill_y = rc.y + 4
        draw_rounded_rect(ctx, pill_x, pill_y, pill_w, 14, 3.5)
        ctx.set_source_rgb(*risk_bg)
        ctx.fill()
        ctx.set_source_rgb(*risk_fg)
        l_r = make_layout(ctx, row["risk"], 6.6, bold=True, width_pt=pill_w, align=Pango.Alignment.CENTER)
        ctx.move_to(pill_x, pill_y + 2.5)
        PangoCairo.show_layout(ctx, l_r)

        rc.y += row_h

    rc.y += 14.0


def render_cwes_and_tech(rc: ReportCanvas, data: dict[str, Any]) -> None:
    cwes = data["active_cwes"].most_common(8)
    needed_h = 30.0 + max(len(cwes), 1) * 18.0
    rc.ensure_space(min(needed_h, 140.0))
    assert rc.ctx is not None

    if cwes:
        # Tabla compacta de CWEs
        cwe_cols = [("Código", 68.0), ("Debilidad Detectada (CWE)", 375.0), ("Incidencias", 72.28)]
        ctx = rc.ctx
        ctx.set_source_rgb(*SLATE_100)
        ctx.rectangle(MARGIN_X, rc.y, CONTENT_W, 20)
        ctx.fill()
        x = MARGIN_X + 6
        for idx_c, (ctitle, cw) in enumerate(cwe_cols):
            ctx.set_source_rgb(*NAVY_DARK)
            al = Pango.Alignment.RIGHT if idx_c == 2 else Pango.Alignment.LEFT
            l_ch = make_layout(ctx, ctitle, 7.6, bold=True, width_pt=cw - 10, align=al)
            ctx.move_to(x, rc.y + 4)
            PangoCairo.show_layout(ctx, l_ch)
            x += cw
        rc.y += 20

        for idx, (cwe, cnt) in enumerate(cwes):
            if rc.ensure_space(19):
                pass
            ctx = rc.ctx
            desc = CWE_DESCRIPTIONS.get(cwe, "Debilidad de seguridad clasificada")
            ctx.set_source_rgb(*(WHITE if idx % 2 == 0 else SLATE_50))
            ctx.rectangle(MARGIN_X, rc.y, CONTENT_W, 18)
            ctx.fill()
            ctx.set_source_rgb(*SLATE_200)
            ctx.set_line_width(0.5)
            ctx.move_to(MARGIN_X, rc.y + 18)
            ctx.line_to(PAGE_W - MARGIN_X, rc.y + 18)
            ctx.stroke()

            ctx.set_source_rgb(*USFX_CRIMSON)
            l_c1 = make_layout(ctx, cwe, 7.6, bold=True, width_pt=cwe_cols[0][1] - 10)
            ctx.move_to(MARGIN_X + 6, rc.y + 3.5)
            PangoCairo.show_layout(ctx, l_c1)

            ctx.set_source_rgb(*SLATE_700)
            l_c2 = make_layout(ctx, desc, 7.6, width_pt=cwe_cols[1][1] - 10, ellipsize=True)
            ctx.move_to(MARGIN_X + 6 + cwe_cols[0][1], rc.y + 3.5)
            PangoCairo.show_layout(ctx, l_c2)

            ctx.set_source_rgb(*NAVY_DARK)
            l_c3 = make_layout(ctx, str(cnt), 7.6, bold=True, width_pt=cwe_cols[2][1] - 10, align=Pango.Alignment.RIGHT)
            ctx.move_to(MARGIN_X + 6 + cwe_cols[0][1] + cwe_cols[1][1], rc.y + 3.5)
            PangoCairo.show_layout(ctx, l_c3)

            rc.y += 18
        rc.y += 10.0

    # Resumen de tecnologías y aprendizajes institucionales
    blocks: list[tuple[str, str]] = []
    if data["stack_counts"]:
        st_str = ", ".join(f"{k} ({v})" for k, v in data["stack_counts"].most_common(8))
        blocks.append(("Stacks detectados:", st_str))
    if data["fw_counts"]:
        fw_str = ", ".join(f"{k} ({v})" for k, v in data["fw_counts"].most_common(10))
        blocks.append(("Frameworks / Drivers:", fw_str))
    if data["pattern_counts"]:
        pat_str = " | ".join(f"({v}x) {k}" for k, v in data["pattern_counts"].most_common(4))
        blocks.append(("Patrones institucionales observados:", pat_str))
    if data["gap_counts"]:
        gap_str = " | ".join(f"({v}x) {k}" for k, v in data["gap_counts"].most_common(3))
        blocks.append(("Brechas de cobertura para evolución:", gap_str))

    for label, text in blocks:
        assert rc.ctx is not None
        l_b = make_layout(rc.ctx, f"{label} {text}", 7.9, width_pt=CONTENT_W - 16)
        bh = layout_height(l_b) + 10.0
        rc.ensure_space(bh)
        ctx = rc.ctx
        draw_rounded_rect(ctx, MARGIN_X, rc.y, CONTENT_W, bh, 4)
        ctx.set_source_rgb(*SLATE_50)
        ctx.fill_preserve()
        ctx.set_source_rgb(*SLATE_200)
        ctx.set_line_width(0.6)
        ctx.stroke()

        ctx.set_source_rgb(*NAVY_DARK)
        l_lbl = make_layout(ctx, label, 7.9, bold=True, width_pt=CONTENT_W - 16)
        # Renderizado combinado con Pango markup limpio
        esc = (
            text.replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
        )
        esc_lbl = label.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        l_mix = PangoCairo.create_layout(ctx)
        desc = Pango.FontDescription()
        desc.set_family(FONT_FAMILY)
        desc.set_size(int(7.9 * Pango.SCALE))
        l_mix.set_font_description(desc)
        l_mix.set_width(int((CONTENT_W - 16) * Pango.SCALE))
        l_mix.set_wrap(Pango.WrapMode.WORD_CHAR)
        l_mix.set_markup(f"<b>{esc_lbl}</b> {esc}", -1)
        _ = l_lbl
        ctx.move_to(MARGIN_X + 8, rc.y + 5)
        PangoCairo.show_layout(ctx, l_mix)
        rc.y += layout_height(l_mix) + 13.0


def render_recommendations(rc: ReportCanvas, data: dict[str, Any]) -> None:
    crit_sys = [r["alias"] for r in data["system_rows"] if r["risk"] == "CRÍTICO"]
    high_sys = [r["alias"] for r in data["system_rows"] if r["risk"] == "ALTO"]

    pil = data["active_pillars"]
    top_pillar = max(pil.items(), key=lambda kv: kv[1])[0] if sum(pil.values()) > 0 else "exposed-urls"
    pillar_names = {
        "exposed-urls": "URLs Expuestas y Control de Acceso",
        "sqli": "SQL Injection (consultas parametrizadas)",
        "input-validation": "Validación de Datos de Entrada y Archivos",
    }

    bullets: list[str] = []
    if crit_sys:
        bullets.append(
            f"1. Atención inmediata (0–48 h): priorizar remediación en sistemas en riesgo CRÍTICO ({', '.join(crit_sys[:6])})."
        )
    if high_sys:
        bullets.append(
            f"2. Corto plazo (1 semana): cerrar hallazgos ALTOS en {', '.join(high_sys[:6])} y retirar archivos sensibles de webroot."
        )
    if not crit_sys and not high_sys:
        bullets.append(
            "1. Mantener controles preventivos vigentes y continuar incorporando los demás sistemas DTIC a la línea base."
        )

    bullets.append(
        f"• Estándar prioritario de desarrollo: reforzar capacitación y checklists sobre {pillar_names[top_pillar]} (pilar con mayor incidencia actual)."
    )
    bullets.append(
        "• Re-auditoría de verificación: tras aplicar parches, ejecutar nuevamente dtic-security-audit sobre cada sistema para actualizar la tendencia de cierre."
    )

    for b in bullets:
        assert rc.ctx is not None
        l_b = make_layout(rc.ctx, b, 8.2, width_pt=CONTENT_W - 12)
        bh = layout_height(l_b) + 5.0
        rc.ensure_space(bh)
        rc.ctx.set_source_rgb(*SLATE_700)
        rc.ctx.move_to(MARGIN_X + 6, rc.y)
        PangoCairo.show_layout(rc.ctx, l_b)
        rc.y += bh


def build_pdf(args: argparse.Namespace) -> int:
    repo_root = resolve_repo_root()
    log_dir = resolve_log_dir(args.log_dir, repo_root)
    output_path = resolve_output_path(args.output, repo_root)

    runs = load_runs(log_dir)
    systems_filter: set[str] = set()
    for item in args.system or []:
        for part in item.split(","):
            if part.strip():
                systems_filter.add(part.strip())

    data = aggregate_data(runs, args.since, args.until, systems_filter)

    scope_parts: list[str] = []
    if args.since or args.until:
        scope_parts.append(f"Periodo {args.since or '...'} a {args.until or 'hoy'}")
    else:
        scope_parts.append("Histórico acumulado")
    if systems_filter:
        scope_parts.append(f"Sistemas: {', '.join(sorted(systems_filter))}")

    generated_at = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    rc = ReportCanvas(
        subtitle=args.subtitle or "",
        scope_label=" · ".join(scope_parts),
        generated_at=generated_at,
    )

    rc.draw_section_title("1. Resumen Ejecutivo", min_body_h=72)
    render_kpi_cards(rc, data)

    rc.draw_section_title("2. Distribución por Severidad y Pilares Prioritarios DTIC", min_body_h=120)
    render_bar_charts(rc, data)

    rc.draw_section_title("3. Estado Consolidado por Sistema Auditado", min_body_h=60)
    render_systems_table(rc, data)

    rc.draw_section_title("4. Principales Debilidades (CWE) y Cobertura Tecnológica", min_body_h=60)
    render_cwes_and_tech(rc, data)

    rc.draw_section_title("5. Conclusiones y Plan de Acción Institucional", min_body_h=50)
    render_recommendations(rc, data)

    pages = rc.write_pdf(output_path)
    print(
        f"PDF institucional generado: {output_path} "
        f"(paginas={pages}, sistemas={data['unique_systems']}, hallazgos_vigentes={data['active_total']})"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Genera el reporte consolidado de avance institucional DTIC en PDF."
    )
    parser.add_argument("--log-dir", help="Directorio de telemetría con runs/*.json (default: DTIC_AUDIT_HOME/audit-log)")
    parser.add_argument("-o", "--output", help="Ruta del PDF de salida (default: reports/informe-avance-institucional-dtic-YYYY-MM-DD.pdf)")
    parser.add_argument("--since", help="Filtrar corridas desde fecha YYYY-MM-DD (inclusive)")
    parser.add_argument("--until", help="Filtrar corridas hasta fecha YYYY-MM-DD (inclusive)")
    parser.add_argument("--system", action="append", help="Filtrar por system_alias (repetible o separado por comas)")
    parser.add_argument("--subtitle", help="Etiqueta o título de corte en portada (ej. 'Corte Diciembre 2026')")
    args = parser.parse_args()
    return build_pdf(args)


if __name__ == "__main__":
    sys.exit(main())
