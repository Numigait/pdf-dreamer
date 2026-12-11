"""Isolated PyMuPDF worker executed inside a 0-capability Windows AppContainer."""
from __future__ import annotations

import msvcrt
import os
from pathlib import Path
import sys
from typing import Any

# Isolate binary IPC stdout on a private duplicated fd BEFORE importing third-party libs
# (e.g. PyMuPDF deprecation prints to stdout) so stray stdout output goes to stderr.
if __name__ == "__main__":
    _IPC_OUT_FD = os.dup(1)
    os.dup2(2, 1)
    msvcrt.setmode(_IPC_OUT_FD, os.O_BINARY)
    _IPC_STDOUT: Any = os.fdopen(_IPC_OUT_FD, "wb", buffering=0)
    sys.stdout = sys.stderr
else:
    _IPC_STDOUT = None

# Configure paths without executing site.py (-S -B -I flags).
# Strict priority: _BASE_DIR > --extra-site > sys.prefix\Lib\site-packages > sys.base_prefix\Lib\site-packages.
_BASE_DIR = Path(__file__).resolve().parent
_CANDIDATE_PATHS = [str(_BASE_DIR)]
_argv_iter = iter(sys.argv[1:])
for _arg in _argv_iter:
    if _arg == "--extra-site":
        _extra = next(_argv_iter, "")
        if _extra and Path(_extra).is_dir() and _extra not in _CANDIDATE_PATHS:
            _CANDIDATE_PATHS.append(_extra)
for _prefix in (sys.prefix, sys.base_prefix):
    if _prefix:
        _sp = str(Path(_prefix) / "Lib" / "site-packages")
        if _sp not in _CANDIDATE_PATHS:
            _CANDIDATE_PATHS.append(_sp)
for _p in reversed(_CANDIDATE_PATHS):
    if _p in sys.path:
        sys.path.remove(_p)
    sys.path.insert(0, _p)

import io
import json
import struct

import fitz

import engine_annotate
import engine_convert
import engine_ocr
import engine_optimize
import engine_pages
import engine_redact

MAX_META_BYTES = 16 * 1024 * 1024
MAX_FRAME_BLOBS = 1024
MAX_FRAME_TOTAL_BYTES = 220 * 1024 * 1024
MAX_OCR_RASTER_PIXELS = 40_000_000


def _read_exact(stream: Any, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = stream.read(size - len(buf))
        if not chunk:
            if not buf:
                raise EOFError("Fin de flux IPC.")
            raise EOFError("Flux IPC tronqué.")
        buf.extend(chunk)
    return bytes(buf)


def write_frame(stream: Any, meta: dict[str, Any], blobs: list[bytes] | None = None) -> None:
    meta_bytes = json.dumps(meta, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(meta_bytes) > MAX_META_BYTES:
        raise ValueError("En-tête IPC hors limites.")
    blob_list = blobs or []
    if len(blob_list) > MAX_FRAME_BLOBS:
        raise ValueError("Nombre de blocs IPC hors limites.")
    if sum(len(b) for b in blob_list) > MAX_FRAME_TOTAL_BYTES:
        raise ValueError("Volume de données IPC hors limites.")
    stream.write(struct.pack("<I", len(meta_bytes)))
    stream.write(meta_bytes)
    stream.write(struct.pack("<I", len(blob_list)))
    for blob in blob_list:
        stream.write(struct.pack("<I", len(blob)))
        if blob:
            stream.write(blob)
    stream.flush()


def read_frame(stream: Any) -> tuple[dict[str, Any], list[bytes]]:
    meta_len_raw = _read_exact(stream, 4)
    (meta_len,) = struct.unpack("<I", meta_len_raw)
    if meta_len > MAX_META_BYTES:
        raise ValueError("En-tête IPC reçu hors limites.")
    meta_bytes = _read_exact(stream, meta_len)
    meta = json.loads(meta_bytes.decode("utf-8"))
    if not isinstance(meta, dict):
        raise ValueError("En-tête IPC invalide.")

    (blob_count,) = struct.unpack("<I", _read_exact(stream, 4))
    if blob_count > MAX_FRAME_BLOBS:
        raise ValueError("Nombre de blocs IPC hors limites.")

    blobs: list[bytes] = []
    total_bytes = 0
    for _ in range(blob_count):
        (blen,) = struct.unpack("<I", _read_exact(stream, 4))
        total_bytes += blen
        if total_bytes > MAX_FRAME_TOTAL_BYTES:
            raise ValueError("Volume de réponse IPC hors limites.")
        blobs.append(_read_exact(stream, blen) if blen else b"")
    return meta, blobs


def _op_inspect_pdf(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    if not blobs:
        raise ValueError("PDF absent.")
    raw = blobs[0]
    if len(raw) < 8 or b"%PDF-" not in raw[:1024]:
        raise ValueError("Ce fichier n'est pas un PDF valide.")
    try:
        doc = fitz.open(stream=raw, filetype="pdf")
    except Exception as exc:
        raise ValueError(f"Impossible d'ouvrir ce PDF : {exc}") from exc
    try:
        if doc.needs_pass:
            return {"needs_pass": True, "page_count": 0}, []
        cnt = len(doc)
        if cnt == 0:
            raise ValueError("Ce PDF ne contient aucune page.")
        return {"needs_pass": False, "page_count": cnt}, []
    finally:
        doc.close()


def _op_get_doc_info(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    info = engine_pages.get_doc_info(blobs[0], filename=str(params.get("filename") or "document.pdf"))
    return info, []


def _op_render_page_png(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    png = engine_pages.render_page_png(
        blobs[0],
        page_index=int(params["page_index"]),
        dpi=int(params.get("dpi", 144)),
    )
    return {}, [png]


def _op_apply_page_ops(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out = engine_pages.apply_page_ops(blobs[0], list(params["ops"]))
    return {}, [out]


def _op_merge_pdfs(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out = engine_pages.merge_pdfs(blobs)
    return {}, [out]


def _op_extract_pages(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out = engine_pages.extract_pages(blobs[0], list(params["indices"]))
    return {}, [out]


def _op_split_pdf(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    parts = engine_pages.split_pdf(
        blobs[0],
        mode=str(params["mode"]),
        ranges_spec=str(params.get("ranges_spec") or ""),
        base_stem=str(params.get("base_stem") or "document"),
    )
    return {"filenames": [name for name, _ in parts]}, [data for _, data in parts]


def _op_ocr_collect_pages(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    """Render pages requiring WinRT OCR to RGB PNG bytes (no PowerShell inside sandbox)."""
    mode = str(params.get("mode") or "search")
    dpi = max(72, min(300, int(params.get("dpi", 200))))
    page_indices = params.get("page_indices")

    doc = fitz.open(stream=blobs[0], filetype="pdf")
    items: list[dict[str, Any]] = []
    out_pngs: list[bytes] = []
    try:
        indices = (
            [int(i) for i in page_indices if 0 <= int(i) < len(doc)]
            if page_indices is not None
            else list(range(len(doc)))
        )
        for p_idx in indices:
            page = doc[p_idx]
            if mode == "search":
                page_text = page.get_text("text").strip()
                need = (
                    engine_ocr.page_needs_ocr(page)
                    or (len(page_text) < 80 and len(page.get_images()) > 0)
                    or engine_redact._page_has_large_image(page)
                )
            else:
                need = engine_ocr.page_needs_ocr(page)
            if not need:
                continue
            pr = page.rect
            est_px = max(1.0, (float(pr.width) / 72.0) * dpi) * max(1.0, (float(pr.height) / 72.0) * dpi)
            if est_px > MAX_OCR_RASTER_PIXELS:
                raise ValueError(f"Page n°{p_idx + 1} trop grande pour rastérisation OCR (> 40 Mpixels).")
            pix = page.get_pixmap(dpi=dpi, colorspace=fitz.csRGB, alpha=False)
            items.append(
                {
                    "page": p_idx,
                    "rect": [float(pr.x0), float(pr.y0), float(pr.x1), float(pr.y1)],
                    "pix_width": int(pix.width),
                    "pix_height": int(pix.height),
                }
            )
            out_pngs.append(pix.tobytes("png"))
        return {"pages": items}, out_pngs
    finally:
        doc.close()


def _normalize_precomputed_ocr(raw_map: Any) -> dict[int, dict[str, Any]] | None:
    if raw_map is None or not isinstance(raw_map, dict):
        return None
    return {int(k): v for k, v in raw_map.items()}


def _op_redact_search(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    res = engine_redact.search_redaction_candidates(
        pdf_bytes=blobs[0],
        query=str(params.get("query") or ""),
        pattern_names=list(params.get("pattern_names") or []),
        case_sensitive=bool(params.get("case_sensitive", False)),
        use_ocr=bool(params.get("use_ocr", False)),
        ocr_lang=str(params.get("ocr_lang") or "fr-FR"),
        page_indices=params.get("page_indices"),
        precomputed_ocr=_normalize_precomputed_ocr(params.get("precomputed_ocr")),
    )
    return res, []


def _op_redact_apply(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out, proof = engine_redact.apply_redactions(
        pdf_bytes=blobs[0],
        zones=list(params.get("zones") or []),
        fill=str(params.get("fill") or "black"),
        overlay_text=str(params.get("overlay_text") or ""),
        purge_metadata=bool(params.get("purge_metadata", True)),
        flatten_mode=str(params.get("flatten_mode") or "none"),
        flatten_dpi=int(params.get("flatten_dpi", 220)),
        targeted_terms=list(params.get("targeted_terms") or []),
    )
    return {"proof": proof}, [out]


def _op_scrub_metadata(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out, report = engine_redact.scrub_metadata_only(blobs[0])
    return {"scrub_report": report}, [out]


def _op_list_form_fields(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    fields = engine_annotate.list_form_fields(blobs[0])
    return {"fields": fields}, []


def _op_apply_annotations_and_forms(
    params: dict[str, Any], blobs: list[bytes]
) -> tuple[dict[str, Any], list[bytes]]:
    out, report = engine_annotate.apply_annotations_and_forms(
        blobs[0],
        annotations=list(params.get("annotations") or []),
        form_updates=list(params.get("form_updates") or []),
        flatten=bool(params.get("flatten", False)),
    )
    return {"report": report}, [out]


def _op_compress_pdf(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out, stats = engine_optimize.compress_pdf(blobs[0], level=str(params.get("level") or "balanced"))
    return {"stats": stats}, [out]


def _op_encrypt_pdf(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out = engine_optimize.encrypt_pdf(
        blobs[0],
        user_password=str(params.get("user_password") or ""),
        owner_password=str(params.get("owner_password") or ""),
        allow_print=bool(params.get("allow_print", True)),
        allow_copy=bool(params.get("allow_copy", False)),
    )
    return {}, [out]


def _op_unlock_pdf(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out = engine_optimize.unlock_pdf(blobs[0], password=str(params.get("password") or ""))
    return {}, [out]


def _op_pdf_to_images(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    parts = engine_convert.pdf_to_images(
        blobs[0],
        fmt=str(params.get("fmt") or "png"),
        dpi=int(params.get("dpi", 150)),
        ranges_spec=str(params.get("ranges_spec") or ""),
        base_stem=str(params.get("base_stem") or "document"),
    )
    return {"filenames": [name for name, _ in parts]}, [data for _, data in parts]


def _op_pdf_to_text(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    res = engine_convert.pdf_to_text(
        blobs[0],
        use_ocr=bool(params.get("use_ocr", False)),
        ocr_lang=str(params.get("ocr_lang") or "fr-FR"),
        precomputed_ocr=_normalize_precomputed_ocr(params.get("precomputed_ocr")),
    )
    return res, []


def _op_images_to_pdf(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    out = engine_convert.images_to_pdf(blobs)
    return {}, [out]


def _op_ping(params: dict[str, Any], blobs: list[bytes]) -> tuple[dict[str, Any], list[bytes]]:
    return {"sandboxed": True}, []


_OPS = {
    "ping": _op_ping,
    "inspect_pdf": _op_inspect_pdf,
    "get_doc_info": _op_get_doc_info,
    "render_page_png": _op_render_page_png,
    "apply_page_ops": _op_apply_page_ops,
    "merge_pdfs": _op_merge_pdfs,
    "extract_pages": _op_extract_pages,
    "split_pdf": _op_split_pdf,
    "ocr_collect_pages": _op_ocr_collect_pages,
    "redact_search": _op_redact_search,
    "redact_apply": _op_redact_apply,
    "scrub_metadata": _op_scrub_metadata,
    "list_form_fields": _op_list_form_fields,
    "apply_annotations_and_forms": _op_apply_annotations_and_forms,
    "compress_pdf": _op_compress_pdf,
    "encrypt_pdf": _op_encrypt_pdf,
    "unlock_pdf": _op_unlock_pdf,
    "pdf_to_images": _op_pdf_to_images,
    "pdf_to_text": _op_pdf_to_text,
    "images_to_pdf": _op_images_to_pdf,
}


def main() -> None:
    msvcrt.setmode(sys.stdin.fileno(), os.O_BINARY)
    stdin = sys.stdin.buffer
    if _IPC_STDOUT is not None:
        stdout = _IPC_STDOUT
    else:
        msvcrt.setmode(sys.stdout.fileno(), os.O_BINARY)
        stdout = sys.stdout.buffer
    while True:
        try:
            meta, blobs = read_frame(stdin)
        except EOFError:
            break
        except Exception as exc:
            write_frame(stdout, {"ok": False, "err_type": type(exc).__name__, "error": str(exc)}, [])
            break

        op = meta.get("op")
        handler = _OPS.get(str(op))
        if handler is None:
            write_frame(
                stdout,
                {"ok": False, "err_type": "ValueError", "error": f"Opération sandbox inconnue : {op}"},
                [],
            )
            continue

        try:
            data, out_blobs = handler(meta.get("params") or {}, blobs)
            write_frame(stdout, {"ok": True, "data": data}, out_blobs)
        except Exception as exc:
            write_frame(
                stdout,
                {"ok": False, "err_type": type(exc).__name__, "error": str(exc)},
                [],
            )


if __name__ == "__main__":
    main()
