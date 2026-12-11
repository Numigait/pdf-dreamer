"""Local conversions: PDF -> Images, PDF -> TXT (+ WinRT OCR), Images -> PDF, Office -> PDF via LibreOffice."""
from __future__ import annotations

import io
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import time
from typing import Any

from engine_ocr import ocr_page, page_needs_ocr, validate_ocr_lang
from security import MAX_PDF_BYTES, sanitize_filename

ALLOWED_OFFICE_EXTS = {".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp"}
ALLOWED_IMAGE_FORMATS = {"PNG", "JPEG", "BMP", "GIF", "TIFF"}
MAX_OFFICE_BYTES = 100 * 1024 * 1024
MAX_CONVERT_IMAGES = 200
MAX_IMAGE_PIXELS = 80_000_000
MAX_IMAGE_SIDE = 25_000
MAX_PDF_PAGE_PT = 14_400.0
MAX_RASTER_PIXELS = 40_000_000


def find_libreoffice() -> str | None:
    """Locate local LibreOffice binary safely without modifying system state."""
    candidates = (
        r"C:\Program Files\LibreOffice\program\soffice.com",
        r"C:\Program Files\LibreOffice\program\soffice.exe",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.com",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
    )
    for c in candidates:
        if os.path.isfile(c):
            return c
    return shutil.which("soffice")


def pdf_to_images(
    pdf_bytes: bytes,
    fmt: str = "png",
    dpi: int = 150,
    ranges_spec: str = "",
    base_stem: str = "document",
) -> list[tuple[str, bytes]]:
    """Export selected or all PDF pages to in-memory PNG/JPEG byte buffers."""
    fmt_norm = str(fmt or "png").strip().lower()
    if fmt_norm == "jpg":
        fmt_norm = "jpeg"
    if fmt_norm not in {"png", "jpeg"}:
        raise ValueError(f"Format d'image non autorisé : {fmt}")

    try:
        safe_dpi = max(72, min(300, int(dpi)))
    except (TypeError, ValueError) as exc:
        raise ValueError("Résolution DPI invalide.") from exc

    clean_stem = sanitize_filename(base_stem, default="document")
    ext = "png" if fmt_norm == "png" else "jpg"

    import fitz
    from engine_pages import parse_page_ranges

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        total = len(doc)
        if total == 0:
            raise ValueError("Le PDF est vide.")
        if ranges_spec and ranges_spec.strip():
            groups = parse_page_ranges(ranges_spec, total)
            seen: set[int] = set()
            indices: list[int] = []
            for grp in groups:
                for p in grp:
                    if p not in seen:
                        seen.add(p)
                        indices.append(p)
        else:
            indices = list(range(total))

        if len(indices) > MAX_CONVERT_IMAGES:
            raise ValueError(f"Plafond dépassé : maximum {MAX_CONVERT_IMAGES} images par export.")

        results: list[tuple[str, bytes]] = []
        for idx in indices:
            page = doc[idx]
            pr = page.rect
            est_px = max(1.0, (float(pr.width) / 72.0) * safe_dpi) * max(1.0, (float(pr.height) / 72.0) * safe_dpi)
            if est_px > MAX_RASTER_PIXELS:
                raise ValueError(f"Page n°{idx + 1} trop grande pour export image (> 40 Mpixels).")
            pix = page.get_pixmap(dpi=safe_dpi, colorspace=fitz.csRGB, alpha=False)
            if fmt_norm == "png":
                img_bytes = pix.tobytes("png")
            else:
                img_bytes = pix.tobytes("jpeg", jpg_quality=90)
            results.append((f"{clean_stem}_p{idx + 1:03d}.{ext}", img_bytes))
        return results
    finally:
        doc.close()


def pdf_to_text(
    pdf_bytes: bytes,
    use_ocr: bool = False,
    ocr_lang: str = "fr-FR",
    precomputed_ocr: dict[int, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Extract UTF-8 plain text page by page, with optional zero-disk WinRT OCR for scans."""
    import fitz

    clean_lang = validate_ocr_lang(ocr_lang) if use_ocr else "fr-FR"
    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    sections: list[str] = []
    ocr_pages: list[int] = []
    try:
        total = len(doc)
        for p_idx in range(total):
            page = doc[p_idx]
            txt = page.get_text("text").strip()
            if use_ocr and page_needs_ocr(page):
                if precomputed_ocr is not None:
                    ocr_res = precomputed_ocr.get(p_idx) or {"text": "", "lines": [], "words": []}
                else:
                    ocr_res = ocr_page(page, lang=clean_lang, dpi=200)
                ocr_txt = str(ocr_res.get("text") or "").strip()
                if ocr_txt:
                    txt = ocr_txt
                    ocr_pages.append(p_idx)
            sections.append(f"=== Page {p_idx + 1} ===\n{txt}")
        full_text = "\n\n".join(sections)
        return {
            "text": full_text,
            "page_count": total,
            "char_count": len(full_text),
            "ocr_pages": ocr_pages,
        }
    finally:
        doc.close()


def _read_tiff_ifd_ints(tiff_data: bytes, wanted_tags: set[int]) -> dict[int, int]:
    """Read integer tag values from TIFF IFD0 without external libraries."""
    result: dict[int, int] = {}
    if len(tiff_data) < 8:
        return result
    if tiff_data[:4] == b"II*\x00":
        endian = "<"
    elif tiff_data[:4] == b"MM\x00*":
        endian = ">"
    else:
        return result
    ifd_off = struct.unpack(f"{endian}I", tiff_data[4:8])[0]
    if ifd_off < 8 or ifd_off + 2 > len(tiff_data):
        return result
    entry_count = struct.unpack(f"{endian}H", tiff_data[ifd_off : ifd_off + 2])[0]
    for i in range(min(entry_count, 128)):
        base = ifd_off + 2 + i * 12
        if base + 12 > len(tiff_data):
            break
        tag, field_type, count = struct.unpack(f"{endian}HHI", tiff_data[base : base + 8])
        if tag in wanted_tags and count == 1:
            raw_val = tiff_data[base + 8 : base + 12]
            if field_type == 3:
                result[tag] = struct.unpack(f"{endian}H", raw_val[:2])[0]
            elif field_type == 4:
                result[tag] = struct.unpack(f"{endian}I", raw_val)[0]
    return result


def _exif_orientation_to_rot(orient: int) -> int:
    return {3: 180, 6: 90, 8: 270}.get(orient, 0)


def _sniff_image_header(blob: bytes, idx: int) -> tuple[str, int, int, int]:
    """Return `(format_name, width, height, clockwise_rot)` and reject bombs/unsupported formats."""
    n = len(blob)
    if n >= 24 and blob[:8] == b"\x89PNG\r\n\x1a\n" and blob[12:16] == b"IHDR":
        w, h = struct.unpack(">II", blob[16:24])
        return "PNG", int(w), int(h), 0

    if n >= 12 and blob[:4] == b"RIFF" and blob[8:12] == b"WEBP":
        raise ValueError(
            f"Format WebP (image n°{idx + 1}) non pris en charge dans la sandbox isolée (utilise PNG, JPEG ou BMP)."
        )

    if n >= 26 and blob[:2] == b"BM":
        hdr_sz = struct.unpack("<I", blob[14:18])[0]
        if hdr_sz == 12:
            w, h = struct.unpack("<HH", blob[18:22])
        else:
            w, h_raw = struct.unpack("<ii", blob[18:26])
            h = abs(h_raw)
        return "BMP", int(w), int(h), 0

    if n >= 10 and blob[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", blob[6:10])
        return "GIF", int(w), int(h), 0

    if n >= 8 and blob[:4] in (b"II*\x00", b"MM\x00*"):
        tags = _read_tiff_ifd_ints(blob, {0x0100, 0x0101, 0x0112})
        return "TIFF", int(tags.get(0x0100, 0)), int(tags.get(0x0101, 0)), _exif_orientation_to_rot(tags.get(0x0112, 1))

    if n >= 4 and blob[:3] == b"\xff\xd8\xff":
        pos = 2
        w, h, rot = 0, 0, 0
        sof_markers = {
            0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
            0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF,
        }
        while pos < n:
            while pos < n and blob[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            marker = blob[pos]
            pos += 1
            if marker in (0xD8, 0xD9, 0x01) or (0xD0 <= marker <= 0xD7):
                continue
            if marker == 0xDA or pos + 2 > n:
                break
            seg_len = struct.unpack(">H", blob[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > n:
                break
            if marker == 0xE1 and blob[pos + 2 : pos + 8] == b"Exif\x00\x00":
                tags = _read_tiff_ifd_ints(blob[pos + 8 : pos + seg_len], {0x0112})
                rot = _exif_orientation_to_rot(tags.get(0x0112, 1))
            elif marker in sof_markers and seg_len >= 7 and pos + 7 <= n:
                h, w = struct.unpack(">HH", blob[pos + 3 : pos + 7])
            pos += seg_len
        return "JPEG", int(w), int(h), rot

    raise ValueError(f"Format de l'image n°{idx + 1} non pris en charge ou corrompu.")


def images_to_pdf(image_blobs: list[bytes]) -> bytes:
    """Assemble validated in-memory PNG/JPEG/BMP/GIF/TIFF images into a clean multi-page PDF."""
    if not image_blobs:
        raise ValueError("Aucune image fournie.")
    if len(image_blobs) > MAX_CONVERT_IMAGES:
        raise ValueError(f"Maximum {MAX_CONVERT_IMAGES} images par conversion.")

    import fitz

    out = fitz.open()
    try:
        for idx, blob in enumerate(image_blobs):
            if not isinstance(blob, (bytes, bytearray)) or not blob:
                raise ValueError(f"Image n°{idx + 1} vide ou invalide.")
            raw = bytes(blob)
            fmt, w_px, h_px, exif_rot = _sniff_image_header(raw, idx)
            if (
                w_px <= 0
                or h_px <= 0
                or w_px > MAX_IMAGE_SIDE
                or h_px > MAX_IMAGE_SIDE
                or (w_px * h_px) > MAX_IMAGE_PIXELS
            ):
                raise ValueError(f"Dimensions de l'image n°{idx + 1} hors limites.")

            out_w, out_h = (h_px, w_px) if exif_rot in (90, 270) else (w_px, h_px)
            target_w = 842.0 if out_w > out_h else 595.0
            target_h = max(20.0, round(target_w * (out_h / max(out_w, 1)), 2))
            if target_h > MAX_PDF_PAGE_PT:
                raise ValueError(f"Ratio d'aspect de l'image n°{idx + 1} hors limites PDF.")

            tmp_doc = fitz.open()
            try:
                tp = tmp_doc.new_page(width=out_w, height=out_h)
                tp.insert_image(tp.rect, stream=raw, rotate=exif_rot)
                pix = tp.get_pixmap(dpi=72, colorspace=fitz.csRGB, alpha=False)
                clean_bytes = pix.tobytes("jpeg", jpg_quality=92) if fmt == "JPEG" else pix.tobytes("png")
            except Exception as exc:
                raise ValueError(f"Image n°{idx + 1} corrompue ou illisible.") from exc
            finally:
                tmp_doc.close()

            page = out.new_page(width=target_w, height=target_h)
            page.insert_image(page.rect, stream=clean_bytes)

        out_bytes = out.tobytes(garbage=4, deflate=True, clean=True)
        if len(out_bytes) > MAX_PDF_BYTES:
            raise ValueError("Le PDF généré dépasse la limite de 150 Mo.")
        return out_bytes
    finally:
        out.close()


def _force_writable(func, target: str, exc_info=None) -> None:
    try:
        os.chmod(target, stat.S_IWRITE)
        func(target)
    except Exception:
        pass


def _cleanup_dir_best_effort(path: Path) -> None:
    """Remove temporary LibreOffice folder cleanly without masking upstream exceptions."""
    for _ in range(10):
        if not path.exists():
            return
        shutil.rmtree(path, ignore_errors=False, onerror=_force_writable)
        if not path.exists():
            return
        time.sleep(0.15)
    shutil.rmtree(path, ignore_errors=True)


def _kill_process_tree(pid: int) -> None:
    """Terminate LibreOffice parent wrapper and any child soffice.bin process on Windows."""
    if os.name == "nt":
        try:
            sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
            tk_exe = os.path.join(sys_root, "System32", "taskkill.exe")
            if not os.path.isfile(tk_exe):
                tk_exe = "taskkill"
            subprocess.run(
                [tk_exe, "/F", "/T", "/PID", str(int(pid))],
                capture_output=True,
                timeout=10,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            pass


def office_to_pdf(file_bytes: bytes, original_filename: str) -> bytes:
    """Convert a local Office document to PDF via isolated headless LibreOffice and wipe temp files."""
    ext = Path(str(original_filename or "")).suffix.lower()
    if ext not in ALLOWED_OFFICE_EXTS:
        raise ValueError(
            f"Extension non prise en charge ({ext or 'aucune'}). Autorisées : {', '.join(sorted(ALLOWED_OFFICE_EXTS))}."
        )
    if not file_bytes:
        raise ValueError("Le fichier Office est vide.")
    if len(file_bytes) > MAX_OFFICE_BYTES:
        raise ValueError("Le fichier Office dépasse la limite de 100 Mo.")

    soffice = find_libreoffice()
    if not soffice:
        raise RuntimeError("LibreOffice local introuvable sur ce PC.")

    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(
        subprocess, "CREATE_NEW_PROCESS_GROUP", 0
    )
    tmp_dir = Path(tempfile.mkdtemp(prefix="pdfd_office_"))
    try:
        in_path = tmp_dir / f"input{ext}"
        out_dir = tmp_dir / "out"
        prof_dir = tmp_dir / "lo_prof"
        out_dir.mkdir(parents=True, exist_ok=True)
        in_path.write_bytes(file_bytes)

        proc = subprocess.Popen(
            [
                soffice,
                f"-env:UserInstallation={prof_dir.as_uri()}",
                "--headless",
                "--norestore",
                "--nolockcheck",
                "--nofirststartwizard",
                "--convert-to",
                "pdf",
                "--outdir",
                str(out_dir),
                str(in_path),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=creationflags,
        )
        try:
            stdout_txt, stderr_txt = proc.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc.pid)
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.communicate(timeout=5)
            except Exception:
                pass
            raise

        pdf_out = out_dir / "input.pdf"
        if proc.returncode != 0 or not pdf_out.is_file():
            err_msg = (stderr_txt or stdout_txt or "").strip()[:240]
            raise RuntimeError(f"Échec de conversion LibreOffice : {err_msg or f'code {proc.returncode}'}")

        pdf_bytes = pdf_out.read_bytes()
        if len(pdf_bytes) < 8 or b"%PDF-" not in pdf_bytes[:1024]:
            raise RuntimeError("LibreOffice a produit un PDF invalide.")
        if len(pdf_bytes) > MAX_PDF_BYTES:
            raise ValueError("Le PDF converti dépasse la limite de 150 Mo.")
        return pdf_bytes
    finally:
        _cleanup_dir_best_effort(tmp_dir)
