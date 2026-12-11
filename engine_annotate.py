"""Annotations (highlight, comments, free text) and AcroForm widget filling with native flattening."""
from __future__ import annotations

from typing import Any

import fitz

HIGHLIGHT_COLORS: dict[str, tuple[float, float, float]] = {
    "yellow": (1.0, 0.93, 0.25),
    "green": (0.55, 0.92, 0.55),
    "blue": (0.55, 0.82, 1.0),
    "pink": (1.0, 0.68, 0.78),
}

TEXT_COLORS: dict[str, tuple[float, float, float]] = {
    "black": (0.08, 0.08, 0.08),
    "blue": (0.10, 0.25, 0.62),
    "red": (0.72, 0.10, 0.10),
}

MAX_ANNOTATIONS = 500
MAX_FORM_UPDATES = 500
MAX_TEXT_LEN = 4000
MIN_FONTSIZE = 8.0
MAX_FONTSIZE = 48.0


def _rect_to_norm(rect: fitz.Rect, page_rect: fitz.Rect) -> list[float]:
    w = max(float(page_rect.width), 1.0)
    h = max(float(page_rect.height), 1.0)
    nx0 = max(0.0, min(1.0, (rect.x0 - page_rect.x0) / w))
    ny0 = max(0.0, min(1.0, (rect.y0 - page_rect.y0) / h))
    nx1 = max(0.0, min(1.0, (rect.x1 - page_rect.x0) / w))
    ny1 = max(0.0, min(1.0, (rect.y1 - page_rect.y0) / h))
    return [round(nx0, 6), round(ny0, 6), round(nx1, 6), round(ny1, 6)]


def _parse_strict_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or val is None:
        raise ValueError(f"Paramètre entier invalide : {name}")
    try:
        if isinstance(val, float) and not val.is_integer():
            raise ValueError(f"Paramètre entier invalide : {name}")
        return int(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Paramètre entier invalide : {name}") from exc


def _parse_strict_float(val: Any, name: str) -> float:
    if isinstance(val, bool) or val is None:
        raise ValueError(f"Paramètre numérique invalide : {name}")
    try:
        out = float(val)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Paramètre numérique invalide : {name}") from exc
    if out != out:  # NaN check
        raise ValueError(f"Paramètre numérique invalide : {name}")
    return out


def _norm_to_rect(norm: list[Any], page_rect: fitz.Rect) -> fitz.Rect:
    if not isinstance(norm, (list, tuple)) or len(norm) != 4:
        raise ValueError("Coordonnées de zone invalides.")
    nx0, ny0, nx1, ny1 = [_parse_strict_float(v, "rect_norm") for v in norm]
    lx0, lx1 = sorted((max(0.0, min(1.0, nx0)), max(0.0, min(1.0, nx1))))
    ly0, ly1 = sorted((max(0.0, min(1.0, ny0)), max(0.0, min(1.0, ny1))))
    return fitz.Rect(
        page_rect.x0 + lx0 * page_rect.width,
        page_rect.y0 + ly0 * page_rect.height,
        page_rect.x0 + lx1 * page_rect.width,
        page_rect.y0 + ly1 * page_rect.height,
    )


def _normalize_choices(raw_choices: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not raw_choices:
        return out
    for item in raw_choices:
        if isinstance(item, (tuple, list)) and len(item) >= 2:
            out.append({"value": str(item[0]), "label": str(item[1])})
        else:
            s = str(item)
            out.append({"value": s, "label": s})
    return out


def _safe_on_state(widget: fitz.Widget) -> str | None:
    try:
        st = widget.on_state()
        return None if st is None else str(st)
    except Exception:
        return None


def list_form_fields(pdf_bytes: bytes) -> list[dict[str, Any]]:
    """Extract AcroForm widgets with normalized coordinates and editable states."""
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    fields: list[dict[str, Any]] = []
    try:
        for p_idx in range(len(doc)):
            page = doc[p_idx]
            pr = page.rect
            for w in list(page.widgets() or []):
                ftype = str(w.field_type_string or "Text")
                flags = int(w.field_flags or 0)
                read_only = bool(flags & getattr(fitz, "PDF_FIELD_IS_READ_ONLY", 1))
                on_state = _safe_on_state(w) if ftype in {"CheckBox", "RadioButton"} else None
                raw_val = w.field_value
                if ftype == "CheckBox":
                    val: Any = str(raw_val or "").strip().lower() not in {"", "off", "false", "0"}
                elif ftype == "RadioButton":
                    val_str = str(raw_val or "").strip()
                    val = bool(on_state and val_str == on_state) or (
                        val_str.lower() not in {"", "off", "false", "0"} and on_state is None
                    )
                else:
                    val = "" if raw_val is None else str(raw_val)

                fields.append(
                    {
                        "page": p_idx,
                        "xref": int(w.xref),
                        "field_name": str(w.field_name or f"champ_{w.xref}"),
                        "field_type": ftype,
                        "read_only": read_only,
                        "rect_norm": _rect_to_norm(w.rect, pr),
                        "on_state": on_state,
                        "value": val,
                        "choices": _normalize_choices(getattr(w, "choice_values", None)),
                    }
                )
        return fields
    finally:
        doc.close()


def _find_target_widget(
    widgets: list[fitz.Widget],
    xref: int | None,
    field_name: str,
) -> fitz.Widget | None:
    if xref is not None and xref > 0:
        for w in widgets:
            if int(w.xref) == xref:
                return w
    if field_name:
        for w in widgets:
            if str(w.field_name or "") == field_name:
                return w
    return None


def _apply_widget_update(widget: fitz.Widget, value: Any) -> bool:
    flags = int(widget.field_flags or 0)
    if flags & getattr(fitz, "PDF_FIELD_IS_READ_ONLY", 1):
        return False
    ftype = str(widget.field_type_string or "Text")
    if ftype == "CheckBox":
        on_val = _safe_on_state(widget)
        widget.field_value = (on_val if on_val is not None else True) if bool(value) else "Off"
    elif ftype == "RadioButton":
        on_val = _safe_on_state(widget)
        if isinstance(value, bool):
            widget.field_value = (on_val if on_val is not None else True) if value else "Off"
        else:
            s_val = str(value or "").strip()
            if s_val.lower() in {"", "off", "false", "0"}:
                widget.field_value = "Off"
            else:
                widget.field_value = on_val if on_val is not None else s_val
    else:
        widget.field_value = str("" if value is None else value)[:MAX_TEXT_LEN]
    widget.update()
    return True


def _add_annotation(page: fitz.Page, ann: dict[str, Any]) -> None:
    kind = str(ann.get("kind") or "").strip().lower()
    pr = page.rect
    rect = _norm_to_rect(ann.get("rect_norm"), pr)

    if kind == "highlight":
        if rect.width < 2.0 or rect.height < 2.0:
            raise ValueError("Zone de surlignage trop petite.")
        ckey = str(ann.get("color") or "yellow").strip().lower()
        if ckey not in HIGHLIGHT_COLORS:
            raise ValueError(f"Couleur de surlignage non autorisée : {ckey}")
        annot = page.add_highlight_annot(rect)
        annot.set_colors(stroke=HIGHLIGHT_COLORS[ckey])
        annot.set_opacity(0.45)
        annot.update()
        return

    if kind == "note":
        text = str(ann.get("text") or "").strip()[:MAX_TEXT_LEN]
        if not text:
            raise ValueError("Le texte du commentaire est vide.")
        x = max(pr.x0 + 4.0, min(pr.x1 - 24.0, rect.x0))
        y = max(pr.y0 + 4.0, min(pr.y1 - 24.0, rect.y0))
        annot = page.add_text_annot(fitz.Point(x, y), text)
        annot.set_info(title="Note", content=text)
        annot.update()
        return

    if kind == "freetext":
        text = str(ann.get("text") or "").strip()[:MAX_TEXT_LEN]
        if not text:
            raise ValueError("Le texte libre est vide.")
        fontsize = _parse_strict_float(ann.get("fontsize", 12), "fontsize")
        fontsize = max(MIN_FONTSIZE, min(MAX_FONTSIZE, fontsize))

        ckey = str(ann.get("color") or "black").strip().lower()
        if ckey not in TEXT_COLORS:
            raise ValueError(f"Couleur de texte non autorisée : {ckey}")

        w = rect.width
        h = rect.height
        if w < 36.0:
            longest_line = max((len(ln) for ln in text.splitlines()), default=len(text))
            w = max(36.0, min(pr.width * 0.75, longest_line * fontsize * 0.62 + 18.0))
        line_count = max(1, len(text.splitlines()))
        h = max(h, fontsize * 1.45 * line_count + 8.0)

        x0 = max(pr.x0, min(pr.x1 - 24.0, rect.x0))
        y0 = max(pr.y0, min(pr.y1 - fontsize * 1.4, rect.y0))
        x1 = min(pr.x1, x0 + max(24.0, w))
        y1 = min(pr.y1, y0 + max(fontsize * 1.4, h))
        box = fitz.Rect(x0, y0, x1, y1)

        annot = page.add_freetext_annot(
            box,
            text,
            fontsize=fontsize,
            fontname="helv",
            text_color=TEXT_COLORS[ckey],
            fill_color=None,
            border_width=0,
        )
        annot.update()
        return

    raise ValueError(f"Type d'annotation inconnu : {kind}")


def apply_annotations_and_forms(
    pdf_bytes: bytes,
    annotations: list[dict[str, Any]] | None = None,
    form_updates: list[dict[str, Any]] | None = None,
    flatten: bool = False,
) -> tuple[bytes, dict[str, Any]]:
    """Apply annotations & form updates, optionally bake them permanently, and return clean PDF."""
    ann_list = list(annotations or [])
    upd_list = list(form_updates or [])
    if len(ann_list) > MAX_ANNOTATIONS:
        raise ValueError(f"Trop d'annotations en une passe (max {MAX_ANNOTATIONS}).")
    if len(upd_list) > MAX_FORM_UPDATES:
        raise ValueError(f"Trop de champs modifiés en une passe (max {MAX_FORM_UPDATES}).")

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    annotations_added = 0
    forms_updated = 0
    # Keep fitz.Page instances alive alongside their widgets (PyMuPDF binds widget._annot to Page)
    widget_cache: dict[int, tuple[fitz.Page, list[fitz.Widget]]] = {}

    try:
        total = len(doc)
        for item in upd_list:
            if not isinstance(item, dict):
                raise ValueError("Mise à jour de champ invalide.")
            p_idx = _parse_strict_int(item.get("page"), "page")
            if not (0 <= p_idx < total):
                raise ValueError(f"Index de page formulaire hors bornes : {p_idx}")
            if p_idx not in widget_cache:
                pg = doc[p_idx]
                widget_cache[p_idx] = (pg, list(pg.widgets() or []))
            raw_xref = item.get("xref")
            xref = _parse_strict_int(raw_xref, "xref") if raw_xref is not None else None
            fname = str(item.get("field_name") or "")
            target = _find_target_widget(widget_cache[p_idx][1], xref, fname)
            if target is not None and _apply_widget_update(target, item.get("value")):
                forms_updated += 1

        for ann in ann_list:
            if not isinstance(ann, dict):
                raise ValueError("Annotation invalide.")
            p_idx = _parse_strict_int(ann.get("page"), "page")
            if not (0 <= p_idx < total):
                raise ValueError(f"Index de page annotation hors bornes : {p_idx}")
            pg = widget_cache[p_idx][0] if p_idx in widget_cache else doc[p_idx]
            _add_annotation(pg, ann)
            annotations_added += 1

        if flatten:
            doc.bake(annots=True, widgets=True)

        out_bytes = doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        doc.close()

    remaining_annots = 0
    remaining_widgets = 0
    vdoc = fitz.open(stream=out_bytes, filetype="pdf")
    try:
        for page in vdoc:
            remaining_annots += len(list(page.annots() or []))
            remaining_widgets += len(list(page.widgets() or []))
    finally:
        vdoc.close()

    bake_clean = (remaining_annots == 0 and remaining_widgets == 0) if flatten else None
    report = {
        "annotations_added": annotations_added,
        "forms_updated": forms_updated,
        "flattened": bool(flatten),
        "remaining_annots": remaining_annots,
        "remaining_widgets": remaining_widgets,
        "bake_clean": bake_clean,
    }
    return out_bytes, report
