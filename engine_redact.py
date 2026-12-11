"""Destructive PDF redaction engine, sensitive pattern detection, metadata scrub, and zero-residue proof."""
from __future__ import annotations

from collections import Counter
import re
from typing import Any

import fitz

from engine_ocr import map_line_span_to_rects, ocr_page, page_needs_ocr

# --- Sensitive Pattern Validators ------------------------------------------------

_IBAN_CANDIDATE_RE = re.compile(
    r"\b[A-Z]{2}\d{2}(?:[\s-]?[A-Z0-9]{4}){2,7}(?:[\s-]?[A-Z0-9]{1,4})?\b"
)
_EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
_PHONE_FR_RE = re.compile(
    r"(?<!\d)(?:(?:\+|00)\s?33\s?(?:\(0\)\s?)?|0)[1-9](?:[\s.-]?\d{2}){4}(?!\d)"
)
_NIR_RE = re.compile(
    r"\b[12]\s?\d{2}\s?(?:0[1-9]|1[0-2]|20)\s?(?:\d{2}|2[AB])\s?\d{3}\s?\d{3}(?:\s?\d{2})?\b"
)
_SIRET_RE = re.compile(r"\b\d{3}\s?\d{3}\s?\d{3}\s?\d{5}\b")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[\s-]?){13,19}(?!\d)")


def _luhn_ok(digits: str) -> bool:
    if not digits.isdigit():
        return False
    total = 0
    alt = False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _is_valid_iban(candidate: str) -> bool:
    cleaned = re.sub(r"[\s-]+", "", candidate).upper()
    if not (15 <= len(cleaned) <= 34):
        return False
    if not re.match(r"^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    expanded = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    return int(expanded) % 97 == 1


def _is_valid_siret(candidate: str) -> bool:
    digits = re.sub(r"\s+", "", candidate)
    if len(digits) != 14:
        return False
    return _luhn_ok(digits)


def _is_valid_card(candidate: str) -> bool:
    digits = re.sub(r"[\s-]+", "", candidate)
    if not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    return _luhn_ok(digits)


PATTERN_SPECS: dict[str, tuple[str, re.Pattern[str], Any]] = {
    "iban": ("IBAN", _IBAN_CANDIDATE_RE, _is_valid_iban),
    "email": ("E-mail", _EMAIL_RE, None),
    "phone": ("Téléphone", _PHONE_FR_RE, None),
    "nir": ("N° Sécu (NIR)", _NIR_RE, None),
    "siret": ("SIRET", _SIRET_RE, _is_valid_siret),
    "card": ("Carte bancaire", _CARD_RE, _is_valid_card),
}


def _rect_to_norm(rect: fitz.Rect, page_rect: fitz.Rect) -> list[float]:
    w = max(page_rect.width, 1.0)
    h = max(page_rect.height, 1.0)
    nx0 = max(0.0, min(1.0, (rect.x0 - page_rect.x0) / w))
    ny0 = max(0.0, min(1.0, (rect.y0 - page_rect.y0) / h))
    nx1 = max(0.0, min(1.0, (rect.x1 - page_rect.x0) / w))
    ny1 = max(0.0, min(1.0, (rect.y1 - page_rect.y0) / h))
    return [round(nx0, 6), round(ny0, 6), round(nx1, 6), round(ny1, 6)]


def _norm_to_rect(norm: list[float], page_rect: fitz.Rect) -> fitz.Rect:
    nx0, ny0, nx1, ny1 = [float(v) for v in norm]
    lx0, lx1 = sorted((max(0.0, min(1.0, nx0)), max(0.0, min(1.0, nx1))))
    ly0, ly1 = sorted((max(0.0, min(1.0, ny0)), max(0.0, min(1.0, ny1))))
    return fitz.Rect(
        page_rect.x0 + lx0 * page_rect.width,
        page_rect.y0 + ly0 * page_rect.height,
        page_rect.x0 + lx1 * page_rect.width,
        page_rect.y0 + ly1 * page_rect.height,
    )


def _merge_line_rects(rects: list[fitz.Rect]) -> list[fitz.Rect]:
    """Merge horizontally adjacent rects on the same line for tidy selection boxes."""
    if len(rects) <= 1:
        return rects
    ordered = sorted(rects, key=lambda r: (round(r.y0, 1), r.x0))
    merged: list[fitz.Rect] = [fitz.Rect(ordered[0])]
    for r in ordered[1:]:
        last = merged[-1]
        same_line = abs(r.y0 - last.y0) <= 5.0 and abs(r.y1 - last.y1) <= 5.0
        close_x = r.x0 <= last.x1 + 10.0
        if same_line and close_x:
            merged[-1] = last | r
        else:
            merged.append(fitz.Rect(r))
    return merged


def _find_native_rects(page: fitz.Page, term: str, case_sensitive: bool) -> list[fitz.Rect]:
    """Locate native text rectangles for `term` on `page`, including multi-space fallbacks."""
    clean = term.strip()
    if not clean:
        return []

    flags = fitz.TEXT_DEHYPHENATE
    hits = page.search_for(clean, flags=flags)
    if not hits:
        collapsed = " ".join(clean.split())
        if collapsed != clean:
            hits = page.search_for(collapsed, flags=flags)

    if hits and case_sensitive:
        norm_clean = " ".join(clean.split())
        filtered: list[fitz.Rect] = []
        i = 0
        while i < len(hits):
            r = hits[i]
            snippet = page.get_text("text", clip=r + (-2, -2, 2, 2))
            if clean in snippet or norm_clean in " ".join(snippet.split()):
                filtered.append(r)
                i += 1
                continue
            # Handle matches split across line breaks: accumulate consecutive segments
            grouped = [r]
            combined_parts = [snippet.strip()]
            matched_group = False
            for j in range(i + 1, min(len(hits), i + 8)):
                nxt = hits[j]
                if abs(nxt.y0 - grouped[-1].y1) > 28.0:
                    break
                grouped.append(nxt)
                combined_parts.append(page.get_text("text", clip=nxt + (-2, -2, 2, 2)).strip())
                joined = " ".join(" ".join(combined_parts).split())
                if norm_clean in joined:
                    filtered.extend(grouped)
                    i = j + 1
                    matched_group = True
                    break
            if not matched_group:
                i += 1
        hits = filtered

    if hits:
        return _merge_line_rects(hits)

    # Word-sequence fallback for matches split across unusual spacing
    tokens = clean.split()
    if len(tokens) > 1:
        words = page.get_text("words")
        norm_tokens = tokens if case_sensitive else [t.lower() for t in tokens]
        n = len(norm_tokens)
        out: list[fitz.Rect] = []
        for i in range(max(0, len(words) - n + 1)):
            window = [w[4] if case_sensitive else w[4].lower() for w in words[i : i + n]]
            if window == norm_tokens:
                box = fitz.Rect(words[i][:4])
                for w in words[i + 1 : i + n]:
                    box |= fitz.Rect(w[:4])
                out.append(box)
        if out:
            return out

    return []


def _page_has_large_image(page: fitz.Page, min_ratio: float = 0.15) -> bool:
    """Return True when page holds an embedded image covering >= min_ratio of page area."""
    page_area = max(float(page.rect.get_area()), 1.0)
    for img in page.get_images(full=True):
        xref = img[0]
        for bbox in page.get_image_rects(xref):
            if (bbox & page.rect).get_area() / page_area >= min_ratio:
                return True
    return False


def _rect_overlaps_any(box: fitz.Rect, existing: list[fitz.Rect]) -> bool:
    b_area = max(float(box.get_area()), 1.0)
    for r in existing:
        inter = (box & r).get_area()
        if inter > 0 and (inter / b_area >= 0.65 or inter / max(float(r.get_area()), 1.0) >= 0.65):
            return True
    return False


def search_redaction_candidates(
    pdf_bytes: bytes,
    query: str = "",
    pattern_names: list[str] | None = None,
    case_sensitive: bool = False,
    use_ocr: bool = False,
    ocr_lang: str = "fr-FR",
    page_indices: list[int] | None = None,
    precomputed_ocr: dict[int, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Search for text queries and sensitive patterns in native PDF text and/or WinRT OCR."""
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        selected_patterns = [p for p in (pattern_names or []) if p in PATTERN_SPECS]
        indices = (
            [i for i in page_indices if 0 <= i < len(doc)]
            if page_indices is not None
            else list(range(len(doc)))
        )

        candidates: list[dict[str, Any]] = []
        ocr_pages_scanned: list[int] = []
        cid = 1

        for p_idx in indices:
            page = doc[p_idx]
            pr = page.rect
            page_text = page.get_text("text")
            has_native_text = len(page_text.strip()) > 0
            native_boxes: list[fitz.Rect] = []

            # 1. Native text search whenever any native text exists on the page
            if has_native_text:
                if query.strip():
                    for r in _find_native_rects(page, query, case_sensitive=case_sensitive):
                        padded = (r + (-1.5, -1.5, 1.5, 1.5)) & pr
                        native_boxes.append(padded)
                        candidates.append(
                            {
                                "id": f"cand_{cid}",
                                "page": p_idx,
                                "rect_norm": _rect_to_norm(padded, pr),
                                "rect_pt": [round(padded.x0, 2), round(padded.y0, 2), round(padded.x1, 2), round(padded.y1, 2)],
                                "kind": "query",
                                "label": "Recherche",
                                "match_text": query.strip(),
                                "source": "text",
                            }
                        )
                        cid += 1

                for pat_key in selected_patterns:
                    label, regex, validator = PATTERN_SPECS[pat_key]
                    seen_spans: set[str] = set()
                    for m in regex.finditer(page_text):
                        val = m.group(0).strip()
                        if validator is not None and not validator(val):
                            continue
                        if val in seen_spans:
                            continue
                        seen_spans.add(val)
                        for r in _find_native_rects(page, val, case_sensitive=True):
                            padded = (r + (-1.5, -1.5, 1.5, 1.5)) & pr
                            native_boxes.append(padded)
                            candidates.append(
                                {
                                    "id": f"cand_{cid}",
                                    "page": p_idx,
                                    "rect_norm": _rect_to_norm(padded, pr),
                                    "rect_pt": [round(padded.x0, 2), round(padded.y0, 2), round(padded.x1, 2), round(padded.y1, 2)],
                                    "kind": pat_key,
                                    "label": label,
                                    "match_text": val,
                                    "source": "text",
                                }
                            )
                            cid += 1

            # 2. WinRT OCR search on pure scans AND hybrid pages carrying scan images
            should_run_ocr = use_ocr and (
                page_needs_ocr(page)
                or (len(page_text.strip()) < 80 and len(page.get_images()) > 0)
                or _page_has_large_image(page)
            )
            if should_run_ocr:
                if precomputed_ocr is not None:
                    ocr_res = precomputed_ocr.get(p_idx) or {"text": "", "lines": [], "words": []}
                else:
                    ocr_res = ocr_page(page, lang=ocr_lang, dpi=200)
                ocr_pages_scanned.append(p_idx)
                for ln in ocr_res["lines"]:
                    line_txt = ln["text"]
                    line_words = ln["words"]
                    if not line_txt:
                        continue

                    if query.strip():
                        flags = 0 if case_sensitive else re.IGNORECASE
                        q_clean = query.strip()
                        q_parts = [p for p in re.split(r"[\s_-]+", q_clean) if p]
                        q_pat = (
                            r"[\s_.-]+".join(re.escape(p) for p in q_parts)
                            if len(q_parts) > 1
                            else re.escape(q_clean)
                        )
                        for m in re.finditer(q_pat, line_txt, flags):
                            for rx0, ry0, rx1, ry1 in map_line_span_to_rects(line_words, line_txt, m.start(), m.end()):
                                box = fitz.Rect(rx0, ry0, rx1, ry1) & pr
                                if _rect_overlaps_any(box, native_boxes):
                                    continue
                                candidates.append(
                                    {
                                        "id": f"cand_{cid}",
                                        "page": p_idx,
                                        "rect_norm": _rect_to_norm(box, pr),
                                        "rect_pt": [round(box.x0, 2), round(box.y0, 2), round(box.x1, 2), round(box.y1, 2)],
                                        "kind": "query",
                                        "label": "OCR Recherche",
                                        "match_text": m.group(0),
                                        "source": "ocr",
                                    }
                                )
                                cid += 1

                    for pat_key in selected_patterns:
                        label, regex, validator = PATTERN_SPECS[pat_key]
                        for m in regex.finditer(line_txt):
                            val = m.group(0).strip()
                            if validator is not None and not validator(val):
                                continue
                            for rx0, ry0, rx1, ry1 in map_line_span_to_rects(line_words, line_txt, m.start(), m.end()):
                                box = fitz.Rect(rx0, ry0, rx1, ry1) & pr
                                if _rect_overlaps_any(box, native_boxes):
                                    continue
                                candidates.append(
                                    {
                                        "id": f"cand_{cid}",
                                        "page": p_idx,
                                        "rect_norm": _rect_to_norm(box, pr),
                                        "rect_pt": [round(box.x0, 2), round(box.y0, 2), round(box.x1, 2), round(box.y1, 2)],
                                        "kind": pat_key,
                                        "label": f"OCR {label}",
                                        "match_text": val,
                                        "source": "ocr",
                                    }
                                )
                                cid += 1

        return {
            "candidates": candidates,
            "ocr_pages_scanned": ocr_pages_scanned,
            "total": len(candidates),
        }
    finally:
        doc.close()


def _flatten_selected_pages(
    doc: fitz.Document,
    pages_to_flatten: set[int],
    dpi: int = 220,
) -> fitz.Document:
    """Rebuild document into a clean PDF where selected pages are rasterized RGB images."""
    max_raster_pixels = 40_000_000
    clean_doc = fitz.open()
    try:
        for p_idx in range(len(doc)):
            src_page = doc[p_idx]
            if p_idx in pages_to_flatten:
                pr = src_page.rect
                est_px = max(1.0, (float(pr.width) / 72.0) * dpi) * max(1.0, (float(pr.height) / 72.0) * dpi)
                if est_px > max_raster_pixels:
                    raise ValueError("Page trop grande pour l'aplatissement image (> 40 Mpixels).")
                pix = src_page.get_pixmap(dpi=dpi, colorspace=fitz.csRGB, alpha=False)
                new_page = clean_doc.new_page(width=pr.width, height=pr.height)
                new_page.insert_image(new_page.rect, stream=pix.tobytes("png"))
            else:
                clean_doc.insert_pdf(doc, from_page=p_idx, to_page=p_idx)
        return clean_doc
    except Exception:
        clean_doc.close()
        raise


def _count_term_in_bytes(blob: bytes, term: str, *, prelowered: bytes | None = None) -> int:
    if not term or not blob:
        return 0
    low_blob = prelowered if prelowered is not None else blob.lower()
    variants: list[bytes] = []
    seen_needles: set[bytes] = set()
    for text_var in (term.lower(), term):
        for enc in ("utf-8", "latin-1", "utf-16-be", "utf-16-le"):
            try:
                encoded = text_var.encode(enc)
                if encoded:
                    low_n = encoded.lower()
                    if low_n not in seen_needles:
                        seen_needles.add(low_n)
                        variants.append(low_n)
            except UnicodeEncodeError:
                continue
        # Also detect PDF hexadecimal string literals (<...>) in UTF-16BE and Latin-1
        for enc in ("utf-16-be", "latin-1"):
            try:
                hex_bytes = text_var.encode(enc).hex().encode("ascii").lower()
                if hex_bytes and hex_bytes not in seen_needles:
                    seen_needles.add(hex_bytes)
                    variants.append(hex_bytes)
            except UnicodeEncodeError:
                continue
    for needle in variants:
        hits = low_blob.count(needle)
        if hits > 0:
            return hits
    return 0


def _check_zone_pixels(page: fitz.Page, rect: fitz.Rect, fill_mode: str, has_overlay: bool) -> bool:
    """Verify rendered pixels inside redacted zone match expected opaque fill color."""
    if rect.width < 4 or rect.height < 4:
        return True
    pix = page.get_pixmap(dpi=120, clip=rect, colorspace=fitz.csRGB, alpha=False)
    if pix.width < 3 or pix.height < 3:
        return True
    w, h = pix.width, pix.height
    if has_overlay:
        if w < 8 or h < 8:
            return True
        # Inspect 4 inner perimeter corners where centered overlay label does not draw
        pts = [(2, 2), (w - 3, 2), (2, h - 3), (w - 3, h - 3)]
    else:
        xs = [max(0, min(w - 1, int(w * f))) for f in (0.25, 0.5, 0.75)]
        ys = [max(0, min(h - 1, int(h * f))) for f in (0.25, 0.5, 0.75)]
        pts = [(x, y) for x in xs for y in ys]
    samples = [pix.pixel(x, y)[:3] for x, y in pts]
    if fill_mode == "white":
        return all(min(rgb) >= 220 for rgb in samples)
    return all(max(rgb) <= 35 for rgb in samples)


def verify_redaction_proof(
    out_bytes: bytes,
    applied_zones: list[dict[str, Any]],
    targeted_terms: list[str] | None = None,
    auto_terms: list[str] | None = None,
    flattened_pages: set[int] | None = None,
    expect_metadata_clean: bool = True,
) -> dict[str, Any]:
    """Re-open output PDF bytes from scratch and prove zero residual text, streams, metadata, and visual fill."""
    doc = fitz.open(stream=out_bytes, filetype="pdf")
    try:
        zones_text_residual = 0
        zone_failures: list[dict[str, Any]] = []
        pixels_checked = 0
        pixel_failures = 0
        leftover_annots_in_zones = 0

        for z in applied_zones:
            p_idx = z["page"]
            if not (0 <= p_idx < len(doc)):
                continue
            page = doc[p_idx]
            rect = fitz.Rect(z["rect_pt"])
            overlay = (z.get("overlay_text") or "").strip()

            extracted = page.get_text("text", clip=rect).strip()
            if overlay:
                if extracted and extracted != overlay:
                    zones_text_residual += len(extracted)
                    zone_failures.append({"page": p_idx, "residual": extracted})
            else:
                if extracted:
                    zones_text_residual += len(extracted)
                    zone_failures.append({"page": p_idx, "residual": extracted})

            for link in page.get_links():
                if fitz.Rect(link["from"]).intersects(rect):
                    leftover_annots_in_zones += 1
            for widget in page.widgets() or []:
                if widget.rect.intersects(rect):
                    leftover_annots_in_zones += 1
            for annot in page.annots() or []:
                if annot.rect.intersects(rect):
                    leftover_annots_in_zones += 1

            if rect.width >= 4 and rect.height >= 4:
                pix_ok = _check_zone_pixels(
                    page, rect, z.get("fill", "black"), has_overlay=bool(overlay)
                )
                pixels_checked += 1
                if not pix_ok:
                    pixel_failures += 1

        # Check targeted terms in full extracted text
        full_text = "\n".join(doc[i].get_text("text") for i in range(len(doc)))
        full_text_low = full_text.lower()
        terms_text_residual = 0
        leaked_terms: list[str] = []

        # Check all PDF objects & decompressed streams + body bytes before xref table
        streams_residual = 0
        xref_read_errors = 0
        xref_pos = out_bytes.rfind(b"\nxref")
        body_bytes = out_bytes[:xref_pos] if xref_pos > 0 else out_bytes
        stream_corpus_parts: list[bytes] = [body_bytes]
        for xref in range(1, doc.xref_length()):
            try:
                obj_str = doc.xref_object(xref)
                if obj_str:
                    stream_corpus_parts.append(obj_str.encode("utf-8", errors="ignore"))
            except Exception:
                xref_read_errors += 1
            try:
                if doc.xref_is_stream(xref):
                    st = doc.xref_stream(xref)
                    if st:
                        stream_corpus_parts.append(st)
            except Exception:
                xref_read_errors += 1
        stream_corpus = b"\n".join(stream_corpus_parts)
        stream_corpus_low = stream_corpus.lower()
        unscanned_short_terms = False

        for raw_term in targeted_terms or []:
            term = raw_term.strip()
            if len(term) < 3:
                continue
            txt_hits = full_text_low.count(term.lower())
            # Avoid false positives on short 3-4 digit integers in PDF syntax objects
            check_streams = not (term.isdigit() and len(term) <= 5)
            if not check_streams and not flattened_pages:
                unscanned_short_terms = True
            byte_hits = _count_term_in_bytes(stream_corpus, term, prelowered=stream_corpus_low) if check_streams else 0
            if txt_hits > 0:
                terms_text_residual += txt_hits
            if byte_hits > 0:
                streams_residual += byte_hits
            if txt_hits > 0 or byte_hits > 0:
                leaked_terms.append(term)

        # Whole-word + long-stream verification for tokens auto-captured inside manual rectangles
        for tok in auto_terms or []:
            if len(tok) < 4:
                continue
            word_hits = len(re.findall(rf"(?<!\w){re.escape(tok)}(?!\w)", full_text_low))
            byte_hits = 0
            if len(tok) >= 6 and not tok.isdigit():
                byte_hits = _count_term_in_bytes(stream_corpus, tok, prelowered=stream_corpus_low)
            if word_hits > 0:
                terms_text_residual += word_hits
            if byte_hits > 0:
                streams_residual += byte_hits
            if word_hits > 0 or byte_hits > 0:
                leaked_terms.append(tok)

        meta = doc.metadata or {}
        non_empty_meta = {
            k: v for k, v in meta.items() if v and k not in {"format", "encryption"}
        }
        has_xml_meta = bool(doc.get_xml_metadata())
        emb_count = doc.embfile_count()
        toc_count = len(doc.get_toc() or [])
        leftover_redact_annots = 0
        for p in doc:
            for annot in p.annots() or []:
                if annot.type[0] == fitz.PDF_ANNOT_REDACT:
                    leftover_redact_annots += 1

        metadata_clean = (
            (not non_empty_meta)
            and (not has_xml_meta)
            and (emb_count == 0)
            and (toc_count == 0)
        )
        flatten_text_residual = sum(
            len(doc[p_idx].get_text("text").strip())
            for p_idx in (flattened_pages or set())
            if 0 <= p_idx < len(doc)
        )

        meta_ok = metadata_clean if expect_metadata_clean else True
        passed = (
            zones_text_residual == 0
            and terms_text_residual == 0
            and streams_residual == 0
            and xref_read_errors == 0
            and pixel_failures == 0
            and flatten_text_residual == 0
            and leftover_redact_annots == 0
            and leftover_annots_in_zones == 0
            and meta_ok
        )

        return {
            "passed": passed,
            "zones_applied": len(applied_zones),
            "checks": {
                "zones_text_residual": zones_text_residual,
                "terms_text_residual": terms_text_residual,
                "streams_residual": streams_residual,
                "xref_read_errors": xref_read_errors,
                "pixels_checked": pixels_checked,
                "pixel_failures": pixel_failures,
                "flatten_text_residual": flatten_text_residual,
                "leftover_redact_annots": leftover_redact_annots,
                "leftover_annots_in_zones": leftover_annots_in_zones,
                "metadata_clean": metadata_clean,
                "toc_entries_remaining": toc_count,
                "embedded_files_remaining": emb_count,
                "vectors_flattened": bool(flattened_pages),
                "non_empty_metadata_keys": sorted(non_empty_meta.keys()),
                "leaked_terms": leaked_terms,
                "zone_failures": zone_failures,
            },
            "summary_fr": (
                (
                    f"Preuve zéro résidu validée : {len(applied_zones)} zone(s) détruite(s), "
                    f"0 texte caché, 0 flux résiduel, métadonnées et signets purgés."
                    if (bool(flattened_pages) and not unscanned_short_terms)
                    else f"Preuve standard validée : {len(applied_zones)} zone(s) détruite(s), "
                    f"0 texte caché (hors courbes vectorielles partielles sans aplatissement)."
                )
                if passed
                else "Alerte : résidu détecté après caviardage. Active le mode blindé (aplatissement image)."
            ),
        }
    finally:
        doc.close()


def apply_redactions(
    pdf_bytes: bytes,
    zones: list[dict[str, Any]],
    *,
    fill: str = "black",
    overlay_text: str = "",
    purge_metadata: bool = True,
    flatten_mode: str = "none",
    flatten_dpi: int = 220,
    targeted_terms: list[str] | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Apply destructive PDF redactions, scrub metadata/streams, and verify zero-residue proof."""
    if not zones:
        raise ValueError("Aucune zone de caviardage fournie.")
    if flatten_mode not in {"none", "redacted_pages", "all_pages"}:
        raise ValueError(f"Mode d'aplatissement inconnu : {flatten_mode}")

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        applied_zones: list[dict[str, Any]] = []
        redacted_pages: set[int] = set()
        zones_by_page: dict[int, list[tuple[fitz.Rect, str, str]]] = {}

        for z in zones:
            raw_page = z.get("page")
            if isinstance(raw_page, bool):
                raise ValueError("Index de page invalide (booléen).")
            p_idx = int(raw_page)
            if not (0 <= p_idx < len(doc)):
                continue
            page = doc[p_idx]
            pr = page.rect
            rect = _norm_to_rect(z["rect_norm"], pr)
            if rect.width < 1.0 or rect.height < 1.0:
                continue
            z_fill = z.get("fill") or fill
            z_fill = "white" if z_fill == "white" else "black"
            z_overlay = str(z.get("overlay_text") if z.get("overlay_text") is not None else overlay_text).strip()
            zones_by_page.setdefault(p_idx, []).append((rect, z_fill, z_overlay))
            redacted_pages.add(p_idx)
            applied_zones.append(
                {
                    "page": p_idx,
                    "rect_pt": [rect.x0, rect.y0, rect.x1, rect.y1],
                    "fill": z_fill,
                    "overlay_text": z_overlay,
                }
            )

        if not applied_zones:
            raise ValueError("Les zones fournies sont vides ou hors page.")

        # Auto-capture unique tokens located exclusively inside redacted zones (covers manual rectangles)
        doc_word_counts: Counter[str] = Counter()
        for p in doc:
            for w in p.get_text("words"):
                tok = w[4].strip(".,;:()[]{}\"'").lower()
                if len(tok) >= 4:
                    doc_word_counts[tok] += 1

        zone_word_counts: Counter[str] = Counter()
        overlay_norms: set[str] = set()
        for z in applied_zones:
            ov = (z.get("overlay_text") or "").strip().lower()
            if ov:
                overlay_norms.add(ov)
                for part in ov.split():
                    clean_p = part.strip(".,;:()[]{}\"'")
                    if len(clean_p) >= 4:
                        overlay_norms.add(clean_p)
        for p_idx, page_zones in zones_by_page.items():
            page = doc[p_idx]
            for rect, _, _ in page_zones:
                for w in page.get_text("words", clip=rect):
                    cx = (w[0] + w[2]) * 0.5
                    cy = (w[1] + w[3]) * 0.5
                    if not rect.contains(fitz.Point(cx, cy)):
                        continue
                    tok = w[4].strip(".,;:()[]{}\"'").lower()
                    if len(tok) >= 4:
                        zone_word_counts[tok] += 1

        auto_terms = [
            tok
            for tok, zcnt in zone_word_counts.items()
            if zcnt >= doc_word_counts.get(tok, 0) > 0 and tok not in overlay_norms
        ]

        for p_idx, page_zones in zones_by_page.items():
            page = doc[p_idx]

            # Remove hyperlinks, form widgets, and non-redact annotations overlapping redacted areas
            for link in list(page.get_links()):
                lrect = fitz.Rect(link["from"])
                if any(lrect.intersects(r) for (r, _, _) in page_zones):
                    page.delete_link(link)

            for widget in list(page.widgets() or []):
                if any(widget.rect.intersects(r) for (r, _, _) in page_zones):
                    page.delete_widget(widget)

            for annot in list(page.annots() or []):
                if annot.type[0] != fitz.PDF_ANNOT_REDACT and any(
                    annot.rect.intersects(r) for (r, _, _) in page_zones
                ):
                    page.delete_annot(annot)
            for widget in list(page.widgets() or []):
                if any(widget.rect.intersects(r) for (r, _, _) in page_zones):
                    page.delete_widget(widget)

            for rect, z_fill, z_overlay in page_zones:
                fill_rgb = (1.0, 1.0, 1.0) if z_fill == "white" else (0.0, 0.0, 0.0)
                text_rgb = (0.0, 0.0, 0.0) if z_fill == "white" else (1.0, 1.0, 1.0)
                page.add_redact_annot(
                    rect,
                    text=z_overlay or None,
                    fill=fill_rgb,
                    text_color=text_rgb,
                )

            page.apply_redactions(
                images=fitz.PDF_REDACT_IMAGE_PIXELS,
                graphics=fitz.PDF_REDACT_LINE_ART_REMOVE_IF_COVERED,
                text=fitz.PDF_REDACT_TEXT_REMOVE,
            )

        flattened_pages: set[int] = set()
        working_doc = doc
        if flatten_mode == "redacted_pages":
            flattened_pages = set(redacted_pages)
        elif flatten_mode == "all_pages":
            flattened_pages = set(range(len(doc)))

        if flattened_pages:
            working_doc = _flatten_selected_pages(doc, flattened_pages, dpi=max(120, min(300, int(flatten_dpi))))
            doc.close()
            doc = working_doc

        if purge_metadata:
            doc.scrub(
                attached_files=True,
                clean_pages=True,
                embedded_files=True,
                hidden_text=True,
                javascript=True,
                metadata=True,
                redactions=False,
                remove_links=False,
                reset_fields=False,
                reset_responses=False,
                thumbnails=True,
                xml_metadata=True,
            )
            doc.set_metadata({})
            try:
                doc.del_xml_metadata()
            except Exception:
                pass
            try:
                doc.set_toc([])
            except Exception:
                pass

        out_bytes = doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        try:
            doc.close()
        except Exception:
            pass

    proof = verify_redaction_proof(
        out_bytes=out_bytes,
        applied_zones=applied_zones,
        targeted_terms=targeted_terms,
        auto_terms=auto_terms,
        flattened_pages=flattened_pages,
        expect_metadata_clean=purge_metadata,
    )
    return out_bytes, proof


def scrub_metadata_only(pdf_bytes: bytes) -> tuple[bytes, dict[str, Any]]:
    """Strip all PDF metadata, XML XMP, bookmarks/TOC, thumbnails, JS, embedded files, and hidden text."""
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        before_meta = {
            k: v for k, v in (doc.metadata or {}).items() if v and k not in {"format", "encryption"}
        }
        before_xml = bool(doc.get_xml_metadata())
        before_emb = doc.embfile_count()
        before_toc = len(doc.get_toc() or [])

        doc.scrub(
            attached_files=True,
            clean_pages=True,
            embedded_files=True,
            hidden_text=True,
            javascript=True,
            metadata=True,
            redactions=True,
            remove_links=False,
            reset_fields=False,
            reset_responses=False,
            thumbnails=True,
            xml_metadata=True,
        )
        doc.set_metadata({})
        try:
            doc.del_xml_metadata()
        except Exception:
            pass
        try:
            doc.set_toc([])
        except Exception:
            pass

        out_bytes = doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        doc.close()

    check_doc = fitz.open(stream=out_bytes, filetype="pdf")
    try:
        after_meta = {
            k: v for k, v in (check_doc.metadata or {}).items() if v and k not in {"format", "encryption"}
        }
        after_xml = bool(check_doc.get_xml_metadata())
        after_emb = check_doc.embfile_count()
        after_toc = len(check_doc.get_toc() or [])
    finally:
        check_doc.close()

    return out_bytes, {
        "passed": (not after_meta) and (not after_xml) and (after_emb == 0) and (after_toc == 0),
        "removed_metadata_keys": sorted(before_meta.keys()),
        "had_xml_metadata": before_xml,
        "removed_embedded_files": before_emb,
        "removed_toc_entries": before_toc,
        "after_metadata_keys": sorted(after_meta.keys()),
        "after_xml_metadata": after_xml,
        "after_embedded_files": after_emb,
        "after_toc_entries": after_toc,
    }
