#!/usr/bin/env python3
"""
render_system_doc_pdf.py — Convierte la documentación básica del sistema (Markdown)
en un PDF institucional A4 de la DTIC – USFX.

Motores soportados:
  - cairo (default en Linux/GTK): Pycairo + PangoCairo (vectorial de alta calidad).
  - pure  (fallback automático en Windows/macOS sin pycairo): generador PDF 1.4
          100% biblioteca estándar de Python 3 (cero dependencias externas).

Uso:
  python3 render_system_doc_pdf.py docs/DOCUMENTACION_SISTEMA.md [-o docs/DOCUMENTACION_SISTEMA.pdf]
"""

from __future__ import annotations

import argparse
import html
import math
import re
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PAGE_W = 595.28
PAGE_H = 841.89
MARGIN_X = 40.0
MARGIN_TOP = 38.0
MARGIN_BOTTOM = 44.0
CONTENT_W = PAGE_W - 2 * MARGIN_X
CONTENT_BOTTOM = PAGE_H - MARGIN_BOTTOM


# ---------------------------------------------------------------------------
# Parser ligero de Markdown (encabezados, párrafos, listas, tablas, citas, código)
# ---------------------------------------------------------------------------

def parse_markdown(md_text: str) -> tuple[str, list[dict[str, Any]]]:
    lines = md_text.splitlines()
    title = "Documentación Técnica del Sistema"
    blocks: list[dict[str, Any]] = []

    i = 0
    n = len(lines)
    while i < n:
        line = lines[i]
        stripped = line.strip()

        if not stripped or stripped == "---":
            i += 1
            continue

        # Bloque de código cercado (``` ... ```)
        if stripped.startswith("```"):
            lang = stripped[3:].strip()
            code_lines: list[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < n:
                i += 1
            blocks.append({"type": "code", "lang": lang, "text": "\n".join(code_lines)})
            continue

        # Encabezados
        m_h = re.match(r"^(#{1,3})\s+(.+)$", stripped)
        if m_h:
            level = len(m_h.group(1))
            text = m_h.group(2).strip()
            if level == 1 and title == "Documentación Técnica del Sistema":
                title = text
            else:
                blocks.append({"type": f"h{level}", "text": text})
            i += 1
            continue

        # Citas / callouts (> ...)
        if stripped.startswith(">"):
            quote_lines: list[str] = []
            while i < n and lines[i].strip().startswith(">"):
                quote_lines.append(re.sub(r"^>\s?", "", lines[i].strip()))
                i += 1
            blocks.append({"type": "quote", "text": "\n".join(quote_lines)})
            continue

        # Tablas Markdown (| ... |)
        if stripped.startswith("|") and "|" in stripped[1:]:
            table_lines: list[str] = []
            while i < n and lines[i].strip().startswith("|"):
                table_lines.append(lines[i].strip())
                i += 1
            rows: list[list[str]] = []
            for tl in table_lines:
                cells = [c.strip() for c in tl.strip("|").split("|")]
                # Saltar fila separadora |---|---|
                if all(re.match(r"^:?-{2,}:?$", c) for c in cells if c):
                    continue
                rows.append(cells)
            if rows:
                blocks.append({"type": "table", "rows": rows})
            continue

        # Listas (- / * / 1.)
        if re.match(r"^([-*]|\d+\.)\s+", stripped):
            items: list[str] = []
            while i < n and re.match(r"^([-*]|\d+\.)\s+", lines[i].strip()):
                items.append(re.sub(r"^([-*]|\d+\.)\s+", "", lines[i].strip()))
                i += 1
            blocks.append({"type": "list", "items": items})
            continue

        # Párrafo normal
        para_lines: list[str] = []
        while (
            i < n
            and lines[i].strip()
            and not lines[i].strip().startswith(("#", ">", "|", "```", "---"))
            and not re.match(r"^([-*]|\d+\.)\s+", lines[i].strip())
        ):
            para_lines.append(lines[i].strip())
            i += 1
        blocks.append({"type": "paragraph", "text": " ".join(para_lines)})

    return title, blocks


def md_inline_to_pango(text: str) -> str:
    esc = html.escape(text, quote=False)
    esc = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", esc)
    esc = re.sub(r"`([^`]+)`", r"<tt>\1</tt>", esc)
    esc = re.sub(r"\*([^*]+)\*", r"<i>\1</i>", esc)
    return esc


def md_inline_plain(text: str) -> str:
    clean = re.sub(r"\*\*(.+?)\*\*", r"\1", text)
    clean = re.sub(r"`([^`]+)`", r"\1", clean)
    clean = re.sub(r"\*([^*]+)\*", r"\1", clean)
    return clean


# ---------------------------------------------------------------------------
# Motor 1: Pycairo + PangoCairo (vectorial A4 con branding DTIC - USFX)
# ---------------------------------------------------------------------------

def render_with_cairo(title: str, blocks: list[dict[str, Any]], output_path: Path, generated_at: str) -> int:
    import cairo
    import gi

    gi.require_version("Pango", "1.0")
    gi.require_version("PangoCairo", "1.0")
    from gi.repository import Pango, PangoCairo

    FONT = "Noto Sans"
    MONO = "DejaVu Sans Mono"

    def hex_rgb(h: str) -> tuple[float, float, float]:
        h = h.lstrip("#")
        return tuple(int(h[k : k + 2], 16) / 255.0 for k in (0, 2, 4))  # type: ignore[return-value]

    NAVY = hex_rgb("#0F172A")
    CRIMSON = hex_rgb("#991B1B")
    GOLD = hex_rgb("#D97706")
    SLATE_700 = hex_rgb("#334155")
    SLATE_500 = hex_rgb("#64748B")
    SLATE_200 = hex_rgb("#E2E8F0")
    SLATE_100 = hex_rgb("#F1F5F9")
    SLATE_50 = hex_rgb("#F8FAFC")
    AMBER_BG = hex_rgb("#FFFBEB")
    AMBER_BR = hex_rgb("#F59E0B")
    WHITE = (1.0, 1.0, 1.0)

    def rounded_rect(ctx: Any, x: float, y: float, w: float, h: float, r: float) -> None:
        r = min(r, w / 2.0, h / 2.0)
        ctx.new_sub_path()
        ctx.arc(x + w - r, y + r, r, -math.pi / 2, 0)
        ctx.arc(x + w - r, y + h - r, r, 0, math.pi / 2)
        ctx.arc(x + r, y + h - r, r, math.pi / 2, math.pi)
        ctx.arc(x + r, y + r, r, math.pi, 3 * math.pi / 2)
        ctx.close_path()

    def make_layout(
        ctx: Any,
        text: str,
        size: float,
        bold: bool = False,
        width: float | None = None,
        markup: bool = False,
        mono: bool = False,
        align: Any = Pango.Alignment.LEFT,
    ) -> Any:
        lay = PangoCairo.create_layout(ctx)
        fd = Pango.FontDescription()
        fd.set_family(MONO if mono else FONT)
        fd.set_size(int(size * Pango.SCALE))
        fd.set_weight(Pango.Weight.BOLD if bold else Pango.Weight.NORMAL)
        lay.set_font_description(fd)
        lay.set_alignment(align)
        if width is not None:
            lay.set_width(int(width * Pango.SCALE))
            lay.set_wrap(Pango.WrapMode.WORD_CHAR)
        if markup:
            lay.set_markup(text, -1)
        else:
            lay.set_text(text, -1)
        return lay

    def lay_h(lay: Any) -> float:
        _, logical = lay.get_extents()
        return logical.height / Pango.SCALE

    pages: list[Any] = []
    ctx: Any = None
    y = MARGIN_TOP

    def start_page(first: bool = False) -> None:
        nonlocal ctx, y
        surf = cairo.RecordingSurface(cairo.CONTENT_COLOR_ALPHA, cairo.Rectangle(0, 0, PAGE_W, PAGE_H))
        ctx = cairo.Context(surf)
        pages.append(surf)
        if first:
            banner_h = 118.0
            ctx.set_source_rgb(*NAVY)
            ctx.rectangle(0, 0, PAGE_W, banner_h)
            ctx.fill()
            ctx.set_source_rgb(*CRIMSON)
            ctx.rectangle(0, 0, PAGE_W * 0.72, 5.5)
            ctx.fill()
            ctx.set_source_rgb(*GOLD)
            ctx.rectangle(PAGE_W * 0.72, 0, PAGE_W * 0.28, 5.5)
            ctx.fill()

            ctx.set_source_rgb(0.80, 0.85, 0.92)
            l1 = make_layout(ctx, "UNIVERSIDAD MAYOR, REAL Y PONTIFICIA DE SAN FRANCISCO XAVIER DE CHUQUISACA", 7.4, bold=True, width=CONTENT_W)
            ctx.move_to(MARGIN_X, 14)
            PangoCairo.show_layout(ctx, l1)

            ctx.set_source_rgb(0.98, 0.75, 0.28)
            l2 = make_layout(ctx, "Dirección de Tecnologías de la Información y Comunicación (DTIC)", 8.6, bold=True, width=CONTENT_W)
            ctx.move_to(MARGIN_X, 27)
            PangoCairo.show_layout(ctx, l2)

            ctx.set_source_rgb(*WHITE)
            l3 = make_layout(ctx, md_inline_plain(title), 13.0, bold=True, width=CONTENT_W)
            ctx.move_to(MARGIN_X, 45)
            PangoCairo.show_layout(ctx, l3)

            ctx.set_source_rgb(0.118, 0.161, 0.231)
            ctx.rectangle(0, 90, PAGE_W, 28)
            ctx.fill()
            ctx.set_source_rgb(0.84, 0.88, 0.94)
            l4 = make_layout(ctx, f"Documentación Técnica del Sistema  |  Generado: {generated_at}", 7.6, width=CONTENT_W - 140)
            ctx.move_to(MARGIN_X, 98)
            PangoCairo.show_layout(ctx, l4)

            rounded_rect(ctx, PAGE_W - MARGIN_X - 132, 95, 132, 18, 4)
            ctx.set_source_rgb(0.18, 0.24, 0.34)
            ctx.fill()
            ctx.set_source_rgb(0.95, 0.97, 1.0)
            lp = make_layout(ctx, "FICHA TÉCNICA DTIC", 7.0, bold=True, width=132, align=Pango.Alignment.CENTER)
            ctx.move_to(PAGE_W - MARGIN_X - 132, 99)
            PangoCairo.show_layout(ctx, lp)
            y = banner_h + 16.0
        else:
            ctx.set_source_rgb(*CRIMSON)
            ctx.rectangle(MARGIN_X, 22, 24, 2.5)
            ctx.fill()
            ctx.set_source_rgb(*SLATE_500)
            lh = make_layout(ctx, f"DTIC – USFX  |  {md_inline_plain(title)}", 7.8, bold=True, width=CONTENT_W - 32)
            ctx.move_to(MARGIN_X + 32, 18)
            PangoCairo.show_layout(ctx, lh)
            ctx.set_source_rgb(*SLATE_200)
            ctx.set_line_width(0.8)
            ctx.move_to(MARGIN_X, 34)
            ctx.line_to(PAGE_W - MARGIN_X, 34)
            ctx.stroke()
            y = 46.0

    def ensure_space(needed: float) -> bool:
        if y + needed > CONTENT_BOTTOM:
            start_page(first=False)
            return True
        return False

    start_page(first=True)

    for blk in blocks:
        btype = blk["type"]

        if btype == "h2":
            ensure_space(46)
            ctx.set_source_rgb(*CRIMSON)
            ctx.rectangle(MARGIN_X, y + 2, 4, 14)
            ctx.fill()
            ctx.set_source_rgb(*NAVY)
            lay = make_layout(ctx, md_inline_to_pango(blk["text"]), 11.2, bold=True, width=CONTENT_W - 12, markup=True)
            ctx.move_to(MARGIN_X + 10, y)
            PangoCairo.show_layout(ctx, lay)
            y += lay_h(lay) + 8.0

        elif btype == "h3":
            ensure_space(32)
            ctx.set_source_rgb(*NAVY)
            lay = make_layout(ctx, md_inline_to_pango(blk["text"]), 9.5, bold=True, width=CONTENT_W, markup=True)
            ctx.move_to(MARGIN_X, y)
            PangoCairo.show_layout(ctx, lay)
            y += lay_h(lay) + 5.0

        elif btype == "paragraph":
            lay = make_layout(ctx, md_inline_to_pango(blk["text"]), 8.6, width=CONTENT_W, markup=True)
            h = lay_h(lay) + 6.0
            ensure_space(h)
            ctx.set_source_rgb(*SLATE_700)
            ctx.move_to(MARGIN_X, y)
            PangoCairo.show_layout(ctx, lay)
            y += h

        elif btype == "quote":
            lay = make_layout(ctx, md_inline_to_pango(blk["text"]), 8.1, width=CONTENT_W - 22, markup=True)
            bh = lay_h(lay) + 12.0
            ensure_space(bh + 6)
            rounded_rect(ctx, MARGIN_X, y, CONTENT_W, bh, 4)
            ctx.set_source_rgb(*AMBER_BG)
            ctx.fill_preserve()
            ctx.set_source_rgb(*AMBER_BR)
            ctx.set_line_width(0.8)
            ctx.stroke()
            ctx.set_source_rgb(*AMBER_BR)
            ctx.rectangle(MARGIN_X, y, 3.5, bh)
            ctx.fill()
            ctx.set_source_rgb(*SLATE_700)
            ctx.move_to(MARGIN_X + 12, y + 6)
            PangoCairo.show_layout(ctx, lay)
            y += bh + 8.0

        elif btype == "list":
            for item in blk["items"]:
                lay = make_layout(ctx, f"•  {md_inline_to_pango(item)}", 8.4, width=CONTENT_W - 10, markup=True)
                h = lay_h(lay) + 4.0
                ensure_space(h)
                ctx.set_source_rgb(*SLATE_700)
                ctx.move_to(MARGIN_X + 6, y)
                PangoCairo.show_layout(ctx, lay)
                y += h
            y += 4.0

        elif btype == "code":
            lang_label = blk.get("lang") or "texto"
            header_txt = f"Diagrama ({lang_label})" if lang_label.lower() == "mermaid" else f"Código / Comando ({lang_label})"
            code_txt = blk["text"] or " "
            lay_c = make_layout(ctx, code_txt, 7.4, width=CONTENT_W - 18, mono=True)
            bh = lay_h(lay_c) + 24.0
            ensure_space(min(bh + 8, CONTENT_BOTTOM - MARGIN_TOP))
            rounded_rect(ctx, MARGIN_X, y, CONTENT_W, bh, 4)
            ctx.set_source_rgb(*SLATE_50)
            ctx.fill_preserve()
            ctx.set_source_rgb(*SLATE_200)
            ctx.set_line_width(0.8)
            ctx.stroke()
            ctx.set_source_rgb(*SLATE_100)
            ctx.rectangle(MARGIN_X, y, CONTENT_W, 16)
            ctx.fill()
            ctx.set_source_rgb(*SLATE_500)
            lh_c = make_layout(ctx, header_txt, 7.0, bold=True, width=CONTENT_W - 16)
            ctx.move_to(MARGIN_X + 8, y + 3)
            PangoCairo.show_layout(ctx, lh_c)
            ctx.set_source_rgb(*NAVY)
            ctx.move_to(MARGIN_X + 9, y + 19)
            PangoCairo.show_layout(ctx, lay_c)
            y += bh + 8.0

        elif btype == "table":
            rows = blk["rows"]
            ncols = max(len(r) for r in rows)
            if ncols == 0:
                continue
            if ncols == 2:
                col_w = [CONTENT_W * 0.34, CONTENT_W * 0.66]
            elif ncols == 3:
                col_w = [CONTENT_W * 0.28, CONTENT_W * 0.44, CONTENT_W * 0.28]
            else:
                col_w = [CONTENT_W / ncols] * ncols

            def draw_table_row(cells: list[str], is_header: bool, idx_row: int) -> None:
                nonlocal y
                padded = cells + [""] * (ncols - len(cells))
                layouts = [
                    make_layout(
                        ctx,
                        md_inline_to_pango(padded[c]),
                        7.6 if is_header else 7.8,
                        bold=is_header,
                        width=col_w[c] - 10,
                        markup=True,
                    )
                    for c in range(ncols)
                ]
                rh = max(20.0, max(lay_h(l) for l in layouts) + 9.0)
                if ensure_space(rh) and not is_header:
                    draw_table_row(rows[0], True, 0)
                ctx.set_source_rgb(*(NAVY if is_header else (WHITE if idx_row % 2 == 0 else SLATE_50)))
                ctx.rectangle(MARGIN_X, y, CONTENT_W, rh)
                ctx.fill()
                ctx.set_source_rgb(*SLATE_200)
                ctx.set_line_width(0.5)
                ctx.move_to(MARGIN_X, y + rh)
                ctx.line_to(PAGE_W - MARGIN_X, y + rh)
                ctx.stroke()

                x = MARGIN_X + 5
                for c, lay in enumerate(layouts):
                    ctx.set_source_rgb(*(WHITE if is_header else SLATE_700))
                    ctx.move_to(x, y + 4.5)
                    PangoCairo.show_layout(ctx, lay)
                    x += col_w[c]
                y += rh

            ensure_space(46)
            draw_table_row(rows[0], True, 0)
            for idx_r, r in enumerate(rows[1:], start=1):
                draw_table_row(r, False, idx_r)
            y += 10.0

    output_path.parent.mkdir(parents=True, exist_ok=True)
    pdf = cairo.PDFSurface(str(output_path), PAGE_W, PAGE_H)
    total_pages = len(pages)
    for idx, rec_surf in enumerate(pages, start=1):
        pctx = cairo.Context(pdf)
        pctx.set_source_surface(rec_surf, 0, 0)
        pctx.paint()

        pctx.set_source_rgb(*SLATE_200)
        pctx.set_line_width(0.6)
        pctx.move_to(MARGIN_X, PAGE_H - 30)
        pctx.line_to(PAGE_W - MARGIN_X, PAGE_H - 30)
        pctx.stroke()

        pctx.set_source_rgb(*SLATE_500)
        l_l = make_layout(pctx, "DTIC – USFX  |  Documentación Técnica del Sistema (sin credenciales ni secretos)", 7.2, width=CONTENT_W - 90)
        pctx.move_to(MARGIN_X, PAGE_H - 24)
        PangoCairo.show_layout(pctx, l_l)

        l_r = make_layout(pctx, f"Página {idx} de {total_pages}", 7.4, bold=True, width=90, align=Pango.Alignment.RIGHT)
        pctx.move_to(PAGE_W - MARGIN_X - 90, PAGE_H - 24)
        PangoCairo.show_layout(pctx, l_r)
        pdf.show_page()
    pdf.finish()
    return total_pages


# ---------------------------------------------------------------------------
# Motor 2: Fallback 100% Python estándar (PDF 1.4 WinAnsiEncoding, para Windows sin pycairo)
# ---------------------------------------------------------------------------

def _pdf_escape(text: str) -> bytes:
    raw = text.encode("cp1252", errors="replace")
    out = bytearray()
    for b in raw:
        if b in (ord("("), ord(")"), ord("\\")):
            out.append(ord("\\"))
        out.append(b)
    return bytes(out)


def render_with_pure_python(title: str, blocks: list[dict[str, Any]], output_path: Path, generated_at: str) -> int:
    # Aplanar bloques a líneas formateadas (fuente Helvetica/Helvetica-Bold/Courier)
    entries: list[tuple[str, float, str]] = [
        ("F2", 14.0, md_inline_plain(title)),
        ("F1", 8.5, f"DTIC - USFX | Documentacion Tecnica del Sistema | Generado: {generated_at}"),
        ("F1", 6.0, ""),
    ]

    for blk in blocks:
        bt = blk["type"]
        if bt == "h2":
            entries.append(("F1", 6.0, ""))
            entries.append(("F2", 11.5, md_inline_plain(blk["text"])))
        elif bt == "h3":
            entries.append(("F2", 9.8, md_inline_plain(blk["text"])))
        elif bt in ("paragraph", "quote"):
            prefix = "| " if bt == "quote" else ""
            for wline in textwrap.wrap(md_inline_plain(blk["text"]), width=88) or [""]:
                entries.append(("F1", 9.0, prefix + wline))
            entries.append(("F1", 4.0, ""))
        elif bt == "list":
            for it in blk["items"]:
                wrapped = textwrap.wrap(md_inline_plain(it), width=84) or [""]
                for idx_w, wline in enumerate(wrapped):
                    entries.append(("F1", 9.0, ("- " if idx_w == 0 else "  ") + wline))
            entries.append(("F1", 4.0, ""))
        elif bt == "code":
            for cline in (blk["text"] or "").splitlines():
                for wline in textwrap.wrap(cline, width=82) or [""]:
                    entries.append(("F3", 8.0, "  " + wline))
            entries.append(("F1", 4.0, ""))
        elif bt == "table":
            for idx_r, row in enumerate(blk["rows"]):
                row_txt = " | ".join(md_inline_plain(c) for c in row)
                font = "F2" if idx_r == 0 else "F1"
                for wline in textwrap.wrap(row_txt, width=86) or [""]:
                    entries.append((font, 8.5, wline))
            entries.append(("F1", 5.0, ""))

    # Paginar
    pages_ops: list[list[bytes]] = [[]]
    y = PAGE_H - 54.0
    for font, size, text in entries:
        step = size + 4.5
        if y - step < 52.0:
            pages_ops.append([])
            y = PAGE_H - 54.0
        if text:
            cmd = b"BT /" + font.encode() + f" {size:.1f} Tf {MARGIN_X:.1f} {y:.1f} Td (".encode() + _pdf_escape(text) + b") Tj ET\n"
            pages_ops[-1].append(cmd)
        y -= step

    total = len(pages_ops)
    for idx, ops in enumerate(pages_ops, start=1):
        footer = f"DTIC - USFX | Documentacion Tecnica | Pagina {idx} de {total}"
        ops.append(b"BT /F1 8.0 Tf 40.0 28.0 Td (" + _pdf_escape(footer) + b") Tj ET\n")

    # Ensamblar PDF 1.4 válido
    objects: list[bytes] = []
    # 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: F3 Courier
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"")  # placeholder Pages
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")

    page_ids: list[int] = []
    for ops in pages_ops:
        stream = b"".join(ops)
        content_id = len(objects) + 1
        objects.append(f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"endstream")
        page_id = len(objects) + 1
        page_ids.append(page_id)
        objects.append(
            f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PAGE_W:.2f} {PAGE_H:.2f}] "
            f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> /Contents {content_id} 0 R >>".encode()
        )

    kids = " ".join(f"{pid} 0 R" for pid in page_ids)
    objects[1] = f"<< /Type /Pages /Kids [{kids}] /Count {len(page_ids)} >>".encode()

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = [0]
    for obj_num, obj_body in enumerate(objects, start=1):
        offsets.append(len(buf))
        buf.extend(f"{obj_num} 0 obj\n".encode())
        buf.extend(obj_body)
        buf.extend(b"\nendobj\n")

    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode())
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode())
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode()
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_bytes(bytes(buf))
    return total


def main() -> int:
    parser = argparse.ArgumentParser(description="Convierte documentación técnica Markdown del sistema a PDF A4 DTIC.")
    parser.add_argument("input_md", help="Ruta al archivo Markdown fuente (ej. docs/DOCUMENTACION_SISTEMA.md)")
    parser.add_argument("-o", "--output", help="Ruta del PDF de salida (default: mismo nombre con extensión .pdf)")
    parser.add_argument(
        "--engine",
        choices=["auto", "cairo", "pure"],
        default="auto",
        help="Motor de renderizado PDF (default: auto -> cairo con fallback a pure)",
    )
    args = parser.parse_args()

    in_path = Path(args.input_md).expanduser().resolve()
    if not in_path.is_file():
        print(f"Error: no existe el archivo '{in_path}'.", file=sys.stderr)
        return 1

    out_path = Path(args.output).expanduser().resolve() if args.output else in_path.with_suffix(".pdf")
    title, blocks = parse_markdown(in_path.read_text(encoding="utf-8"))
    generated_at = datetime.now(timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")

    used_engine = args.engine
    if args.engine == "auto":
        try:
            pages = render_with_cairo(title, blocks, out_path, generated_at)
            used_engine = "cairo"
        except Exception:
            pages = render_with_pure_python(title, blocks, out_path, generated_at)
            used_engine = "pure"
    elif args.engine == "cairo":
        pages = render_with_cairo(title, blocks, out_path, generated_at)
    else:
        pages = render_with_pure_python(title, blocks, out_path, generated_at)

    print(f"PDF de documentación generado: {out_path} (paginas={pages}, motor={used_engine})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
