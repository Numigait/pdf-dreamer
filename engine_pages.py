"""PDF page operations (info, render, reorder, rotate, delete, merge, extract, split)."""
from __future__ import annotations

import io
import zipfile
from typing import Any

import fitz

from engine_ocr import page_needs_ocr
from security import sanitize_filename

MAX_OUTPUT_PAGES = 1000
MAX_RENDER_PIXELS = 40_000_000


def get_doc_info(pdf_bytes: bytes, filename: str = "document.pdf") -> dict[str, Any]:
    """Return page dimensions, rotation, OCR hints, and non-empty metadata summary."""
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        pages: list[dict[str, Any]] = []
        for idx in range(len(doc)):
            page = doc[idx]
            pr = page.rect
            pages.append(
                {
                    "index": idx,
                    "width_pt": round(float(pr.width), 2),
                    "height_pt": round(float(pr.height), 2),
                    "rotation": int(page.rotation) % 360,
                    "needs_ocr": page_needs_ocr(page),
                }
            )
        raw_meta = doc.metadata or {}
        non_empty_meta = {
            str(k): str(v)[:180]
            for k, v in raw_meta.items()
            if v and k not in {"format", "encryption"}
        }
        emb_count = doc.embfile_count()
        form_field_count = sum(len(list(doc[i].widgets() or [])) for i in range(len(doc)))
        return {
            "filename": filename,
            "page_count": len(doc),
            "file_size": len(pdf_bytes),
            "pages": pages,
            "metadata": non_empty_meta,
            "has_xml_metadata": bool(doc.get_xml_metadata()),
            "embedded_file_count": emb_count,
            "form_field_count": form_field_count,
        }
    finally:
        doc.close()


def render_page_png(pdf_bytes: bytes, page_index: int, dpi: int = 144) -> bytes:
    """Render a single page in RAM to RGB PNG."""
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        if page_index < 0 or page_index >= len(doc):
            raise IndexError(f"Index de page invalide : {page_index}")
        safe_dpi = max(36, min(300, int(dpi)))
        page = doc[page_index]
        pr = page.rect
        est_px = max(1.0, (float(pr.width) / 72.0) * safe_dpi) * max(1.0, (float(pr.height) / 72.0) * safe_dpi)
        if est_px > MAX_RENDER_PIXELS:
            raise ValueError("Dimensions de page trop grandes pour le rendu image (> 40 Mpixels).")
        pix = page.get_pixmap(dpi=safe_dpi, colorspace=fitz.csRGB, alpha=False)
        return pix.tobytes("png")
    finally:
        doc.close()


def apply_page_ops(pdf_bytes: bytes, ops: list[dict[str, Any]]) -> bytes:
    """Rebuild PDF from `ops = [{'source_page': int, 'rotate_delta': int}]`."""
    if not ops:
        raise ValueError("Impossible de supprimer toutes les pages du document.")
    if len(ops) > MAX_OUTPUT_PAGES:
        raise ValueError(f"Plafond dépassé : maximum {MAX_OUTPUT_PAGES} pages produites.")

    src = fitz.open(stream=pdf_bytes, filetype="pdf")
    out = fitz.open()
    try:
        src_count = len(src)
        for item in ops:
            src_idx = int(item["source_page"])
            if not (0 <= src_idx < src_count):
                raise IndexError(f"Page source invalide : {src_idx}")
            delta = int(item.get("rotate_delta", 0)) % 360
            if delta not in {0, 90, 180, 270}:
                raise ValueError(f"Angle de rotation invalide : {delta}")

            out.insert_pdf(src, from_page=src_idx, to_page=src_idx)
            new_page = out[-1]
            if delta:
                new_page.set_rotation((new_page.rotation + delta) % 360)

        # Preserve existing metadata if any (redaction handles scrubbing separately)
        out.set_metadata(src.metadata or {})
        return out.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        out.close()
        src.close()


def merge_pdfs(pdf_bytes_list: list[bytes]) -> bytes:
    """Merge a sequence of in-memory PDFs cleanly without keeping incremental history."""
    if not pdf_bytes_list:
        raise ValueError("Aucun PDF à fusionner.")

    out = fitz.open()
    opened: list[fitz.Document] = []
    try:
        for i, blob in enumerate(pdf_bytes_list):
            doc = fitz.open(stream=blob, filetype="pdf")
            opened.append(doc)
            if doc.needs_pass:
                raise ValueError(f"Le PDF n°{i + 1} est protégé par mot de passe.")
            if len(doc) == 0:
                raise ValueError(f"Le PDF n°{i + 1} ne contient aucune page.")
            out.insert_pdf(doc)
        return out.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        for d in opened:
            try:
                d.close()
            except Exception:
                pass
        out.close()


def parse_page_ranges(spec: str, page_count: int) -> list[list[int]]:
    """Parse 1-based range string like '1-3, 5, 7-9' into groups of 0-based indices."""
    raw = (spec or "").strip()
    if not raw:
        raise ValueError("Saisis au moins une plage de pages (ex. 1-3, 5).")
    groups: list[list[int]] = []
    for part in raw.split(","):
        token = part.strip()
        if not token:
            continue
        if "-" in token:
            halves = token.split("-", 1)
            if len(halves) != 2 or not halves[0].strip().isdigit() or not halves[1].strip().isdigit():
                raise ValueError(f"Plage invalide : '{token}'")
            start = int(halves[0].strip())
            end = int(halves[1].strip())
            if start < 1 or end > page_count or start > end:
                raise ValueError(f"Plage hors bornes (1-{page_count}) : '{token}'")
            groups.append(list(range(start - 1, end)))
        else:
            if not token.isdigit():
                raise ValueError(f"Numéro de page invalide : '{token}'")
            num = int(token)
            if num < 1 or num > page_count:
                raise ValueError(f"Page hors bornes (1-{page_count}) : {num}")
            groups.append([num - 1])
    if not groups:
        raise ValueError("Aucune plage valide trouvée.")
    if sum(len(g) for g in groups) > MAX_OUTPUT_PAGES:
        raise ValueError(f"Plafond dépassé : maximum {MAX_OUTPUT_PAGES} pages extraites par découpe.")
    return groups


def extract_pages(pdf_bytes: bytes, indices_0based: list[int]) -> bytes:
    """Extract selected 0-based page indices into a new PDF."""
    if not indices_0based:
        raise ValueError("Sélectionne au moins une page à extraire.")
    if len(indices_0based) > MAX_OUTPUT_PAGES:
        raise ValueError(f"Plafond dépassé : maximum {MAX_OUTPUT_PAGES} pages extraites.")
    src = fitz.open(stream=pdf_bytes, filetype="pdf")
    out = fitz.open()
    try:
        total = len(src)
        for idx in indices_0based:
            i = int(idx)
            if not (0 <= i < total):
                raise IndexError(f"Index de page hors bornes : {i}")
            out.insert_pdf(src, from_page=i, to_page=i)
        return out.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        out.close()
        src.close()


def split_pdf(
    pdf_bytes: bytes,
    mode: str,
    ranges_spec: str = "",
    base_stem: str = "document",
) -> list[tuple[str, bytes]]:
    """Split PDF either per single page or by 1-based range groups."""
    clean_stem = sanitize_filename(base_stem)
    src = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        total = len(src)
        if total == 0:
            raise ValueError("Le PDF est vide.")

        if mode == "every_page":
            if total > MAX_OUTPUT_PAGES:
                raise ValueError(f"Plafond dépassé : maximum {MAX_OUTPUT_PAGES} pages en découpe.")
            groups = [[i] for i in range(total)]
            results: list[tuple[str, bytes]] = []
            for i, grp in enumerate(groups):
                out = fitz.open()
                try:
                    out.insert_pdf(src, from_page=grp[0], to_page=grp[0])
                    results.append((f"{clean_stem}_p{i + 1:03d}.pdf", out.tobytes(garbage=4, deflate=True, clean=True)))
                finally:
                    out.close()
            return results

        if mode == "ranges":
            groups = parse_page_ranges(ranges_spec, total)
            results = []
            for k, grp in enumerate(groups):
                out = fitz.open()
                try:
                    for p in grp:
                        out.insert_pdf(src, from_page=p, to_page=p)
                    span_label = f"{grp[0] + 1}" if len(grp) == 1 else f"{grp[0] + 1}-{grp[-1] + 1}"
                    results.append(
                        (f"{clean_stem}_lot{k + 1:02d}_p{span_label}.pdf", out.tobytes(garbage=4, deflate=True, clean=True))
                    )
                finally:
                    out.close()
            return results

        raise ValueError(f"Mode de découpe inconnu : {mode}")
    finally:
        src.close()


def pack_zip(files: list[tuple[str, bytes]]) -> bytes:
    """Pack a list of (filename, bytes) into an in-memory ZIP archive."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for fname, data in files:
            zf.writestr(fname, data)
    return buf.getvalue()
