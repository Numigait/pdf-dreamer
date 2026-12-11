"""PDF lossless/image-aware compression, AES-256 encryption, and RAM unlocking."""
from __future__ import annotations

import io
import secrets
import struct
from typing import Any

import fitz

ALLOWED_COMPRESSION_LEVELS = ("lossless", "balanced", "web")
MAX_COMPRESS_IMAGE_PIXELS = 80_000_000
MAX_PASSWORD_LEN = 128


def _sniff_raw_image_dims(blob: bytes) -> tuple[int, int] | None:
    """Quickly inspect encoded image headers to reject decompression bombs before decoding."""
    n = len(blob)
    if n >= 24 and blob[:8] == b"\x89PNG\r\n\x1a\n" and blob[12:16] == b"IHDR":
        w, h = struct.unpack(">II", blob[16:24])
        return int(w), int(h)
    if n >= 26 and blob[:2] == b"BM":
        hdr_sz = struct.unpack("<I", blob[14:18])[0]
        if hdr_sz == 12:
            w, h = struct.unpack("<HH", blob[18:22])
        else:
            w, h_raw = struct.unpack("<ii", blob[18:26])
            h = abs(h_raw)
        return int(w), int(h)
    if n >= 10 and blob[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", blob[6:10])
        return int(w), int(h)
    if n >= 24 and blob[:12] == b"\x00\x00\x00\x0cjP  \r\n\x87\n":
        idx = blob.find(b"ihdr", 12, min(n, 256))
        if idx != -1 and idx + 12 <= n:
            h, w = struct.unpack(">II", blob[idx + 4 : idx + 12])
            return int(w), int(h)
    if n >= 4 and blob[:3] == b"\xff\xd8\xff":
        pos = 2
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
            if marker in sof_markers and seg_len >= 7 and pos + 7 <= n:
                h, w = struct.unpack(">HH", blob[pos + 3 : pos + 7])
                return int(w), int(h)
            pos += seg_len
    return None


def compress_pdf(pdf_bytes: bytes, level: str = "balanced") -> tuple[bytes, dict[str, Any]]:
    """Compress PDF cleanly without ever breaks on transparency or enlarging output size."""
    lvl = str(level or "balanced").strip().lower()
    if lvl not in ALLOWED_COMPRESSION_LEVELS:
        raise ValueError(f"Niveau de compression inconnu : {level}")

    before_bytes = len(pdf_bytes)
    doc_ll = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        lossless_bytes = doc_ll.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        doc_ll.close()

    candidates: list[tuple[bytes, int]] = [
        (pdf_bytes, 0),
        (lossless_bytes, 0),
    ]

    if lvl in {"balanced", "web"}:
        target_dpi = 150.0 if lvl == "balanced" else 110.0
        jpeg_q = 75 if lvl == "balanced" else 55

        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
        images_recompressed = 0
        try:
            skip_xrefs: set[int] = set()
            max_dims_in: dict[int, tuple[float, float]] = {}
            holder_page: dict[int, fitz.Page] = {}

            for page in doc:
                for info in page.get_images(full=True):
                    xref = int(info[0])
                    smask = int(info[1])
                    decl_w = int(info[2] or 0) if len(info) > 2 else 0
                    decl_h = int(info[3] or 0) if len(info) > 3 else 0
                    if smask > 0:
                        skip_xrefs.add(xref)
                        skip_xrefs.add(smask)
                        continue
                    if decl_w > 0 and decl_h > 0 and (
                        decl_w < 64 or decl_h < 64 or (decl_w * decl_h) > MAX_COMPRESS_IMAGE_PIXELS
                    ):
                        skip_xrefs.add(xref)
                        continue
                    holder_page.setdefault(xref, page)
                    try:
                        rects = page.get_image_rects(xref)
                    except Exception:
                        rects = []
                    if rects:
                        w_in = max(abs(float(r.width)) for r in rects) / 72.0
                        h_in = max(abs(float(r.height)) for r in rects) / 72.0
                        prev_w, prev_h = max_dims_in.get(xref, (0.0, 0.0))
                        max_dims_in[xref] = (max(prev_w, w_in), max(prev_h, h_in))

            for xref, page in holder_page.items():
                if xref in skip_xrefs:
                    continue
                try:
                    base = doc.extract_image(xref)
                except Exception:
                    continue
                if not base or int(base.get("smask") or 0) > 0:
                    continue
                orig_img_bytes = base.get("image")
                if not isinstance(orig_img_bytes, (bytes, bytearray)) or not orig_img_bytes:
                    continue
                bw = int(base.get("width") or 0)
                bh = int(base.get("height") or 0)
                if bw > 0 and bh > 0 and (bw < 64 or bh < 64 or (bw * bh) > MAX_COMPRESS_IMAGE_PIXELS):
                    continue
                sniffed = _sniff_raw_image_dims(orig_img_bytes)
                if sniffed is not None:
                    sw, sh = sniffed
                    if sw < 64 or sh < 64 or (sw * sh) > MAX_COMPRESS_IMAGE_PIXELS:
                        continue

                try:
                    pix = fitz.Pixmap(orig_img_bytes)
                    if (
                        pix.width < 64
                        or pix.height < 64
                        or (pix.width * pix.height) > MAX_COMPRESS_IMAGE_PIXELS
                        or pix.alpha
                    ):
                        continue
                    is_gray = pix.n == 1
                    if pix.n not in (1, 3):
                        pix = fitz.Pixmap(fitz.csRGB, pix)
                except Exception:
                    continue

                w_in, h_in = max_dims_in.get(xref, (0.0, 0.0))
                if w_in > 0.05 and h_in > 0.05:
                    max_px_w = max(64, int(round(w_in * target_dpi)))
                    max_px_h = max(64, int(round(h_in * target_dpi)))
                else:
                    max_px_w, max_px_h = pix.width, pix.height

                try:
                    if pix.width > max_px_w or pix.height > max_px_h:
                        ratio = min(max_px_w / pix.width, max_px_h / pix.height)
                        new_w = max(1, int(round(pix.width * ratio)))
                        new_h = max(1, int(round(pix.height * ratio)))
                        tmp_doc = fitz.open()
                        try:
                            tp = tmp_doc.new_page(width=new_w, height=new_h)
                            tp.insert_image(tp.rect, stream=orig_img_bytes)
                            scaled = tp.get_pixmap(
                                dpi=72,
                                colorspace=fitz.csGRAY if is_gray else fitz.csRGB,
                                alpha=False,
                            )
                            jpg_bytes = scaled.tobytes("jpeg", jpg_quality=jpeg_q)
                        finally:
                            tmp_doc.close()
                    else:
                        jpg_bytes = pix.tobytes("jpeg", jpg_quality=jpeg_q)
                except Exception:
                    continue

                if len(jpg_bytes) < len(orig_img_bytes):
                    try:
                        page.replace_image(xref, stream=jpg_bytes)
                        images_recompressed += 1
                    except Exception:
                        pass

            recomp_bytes = doc.tobytes(garbage=4, deflate=True, clean=True)
            candidates.append((recomp_bytes, images_recompressed))
        finally:
            doc.close()

    best_bytes, used_recomp = min(candidates, key=lambda item: len(item[0]))
    after_bytes = len(best_bytes)
    saved_bytes = max(0, before_bytes - after_bytes)
    saved_pct = round((saved_bytes / max(before_bytes, 1)) * 100.0, 1)
    stats = {
        "level": lvl,
        "before_bytes": before_bytes,
        "after_bytes": after_bytes,
        "saved_bytes": saved_bytes,
        "saved_pct": saved_pct,
        "images_recompressed": used_recomp,
    }
    return best_bytes, stats


def encrypt_pdf(
    pdf_bytes: bytes,
    user_password: str,
    owner_password: str = "",
    allow_print: bool = True,
    allow_copy: bool = False,
) -> bytes:
    """Encrypt PDF in memory with AES-256 and permission flags."""
    if not isinstance(user_password, str) or not (1 <= len(user_password) <= MAX_PASSWORD_LEN):
        raise ValueError(f"Saisis un mot de passe d'ouverture (1 à {MAX_PASSWORD_LEN} caractères).")
    if not isinstance(owner_password, str) or len(owner_password) > MAX_PASSWORD_LEN:
        raise ValueError(f"Mot de passe propriétaire trop long (max {MAX_PASSWORD_LEN} caractères).")

    effective_owner_pw = owner_password if owner_password else secrets.token_urlsafe(24)
    perms = 0
    if allow_print:
        perms |= fitz.PDF_PERM_PRINT | fitz.PDF_PERM_PRINT_HQ
    if allow_copy:
        perms |= fitz.PDF_PERM_COPY | fitz.PDF_PERM_ACCESSIBILITY

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        return doc.tobytes(
            garbage=4,
            deflate=True,
            clean=True,
            encryption=fitz.PDF_ENCRYPT_AES_256,
            user_pw=user_password,
            owner_pw=effective_owner_pw,
            permissions=perms,
        )
    finally:
        doc.close()


def unlock_pdf(pdf_bytes: bytes, password: str) -> bytes:
    """Authenticate an encrypted PDF in RAM and re-serialize an unlocked copy."""
    if not isinstance(password, str) or not (1 <= len(password) <= MAX_PASSWORD_LEN):
        raise ValueError("Saisis un mot de passe valide.")

    doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    try:
        if doc.needs_pass:
            if not doc.authenticate(password):
                raise ValueError("Mot de passe incorrect.")
        return doc.tobytes(garbage=4, deflate=True, clean=True)
    finally:
        doc.close()
