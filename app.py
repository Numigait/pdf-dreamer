"""Fast stdlib HTTP server for PDF Dreamer — zero external framework overhead, RAM-backed session."""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
import re
import shutil
import struct
import threading
import time
from pathlib import Path
from typing import Any, Callable
from urllib.parse import parse_qs, unquote, urlparse
import zipfile

from sandbox_win import SandboxedPdfBridge, SandboxError

from security import (
    DEFAULT_OUTPUT_DIR,
    MAX_PDF_BYTES,
    check_http_security,
    ensure_default_output_dir,
    is_forbidden_overwrite,
    pick_save_path_windows,
    sanitize_filename,
    security_headers,
    session_cookie_header,
    unique_non_overwriting_path,
    unique_subfolder,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
ICO_PATH = BASE_DIR / "pdf_dreamer.ico"

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".png": "image/png",
    ".ico": "image/x-icon",
    ".svg": "image/svg+xml",
    ".json": "application/json; charset=utf-8",
}

_PAGE_RENDER_RE = re.compile(r"^/api/doc/page/(\d+)/render$")
_CHUNK_HEX_RE = re.compile(rb"^[0-9a-fA-F]{1,12}$")
_MAX_OCR_PAGES = 200
_MAX_OCR_PNG_BYTES = 25 * 1024 * 1024
_MAX_OCR_PNG_DIM = 16000
_MAX_OCR_PNG_PIXELS = 40_000_000
_SPLIT_ALLOWED_EXTS = frozenset({".pdf"})
_IMAGE_ALLOWED_EXTS = frozenset({".png", ".jpg"})
_RESERVED_DOS_NAMES = frozenset(
    {
        "CON", "PRN", "AUX", "NUL",
        "COM\u00b9", "COM\u00b2", "COM\u00b3",
        "LPT\u00b9", "LPT\u00b2", "LPT\u00b3",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }
)


def _validate_ocr_png_bytes(png_bytes: bytes) -> None:
    """Validate strict PNG signature and IHDR dimensions before host-side WinRT WIC decoding."""
    if not isinstance(png_bytes, (bytes, bytearray)) or len(png_bytes) < 24:
        raise _ApiError(502, "Flux PNG OCR invalide reçu depuis la sandbox.")
    if len(png_bytes) > _MAX_OCR_PNG_BYTES:
        raise _ApiError(502, "Image OCR hors plafond reçue depuis la sandbox.")
    if png_bytes[:8] != b"\x89PNG\r\n\x1a\n" or png_bytes[12:16] != b"IHDR":
        raise _ApiError(502, "Format image non-PNG refusé pour l'OCR hôte.")
    w, h = struct.unpack(">II", png_bytes[16:24])
    if w <= 0 or h <= 0 or w > _MAX_OCR_PNG_DIM or h > _MAX_OCR_PNG_DIM or (w * h) > _MAX_OCR_PNG_PIXELS:
        raise _ApiError(502, "Dimensions PNG OCR hors limites.")


def _sanitize_worker_output_filename(
    raw_name: Any,
    *,
    allowed_exts: frozenset[str],
    fallback_prefix: str,
    index: int,
    default_ext: str,
    used_lower: set[str],
) -> str:
    """Strictly sanitize any filename returned by the untrusted AppContainer worker."""
    text = str(raw_name or "").strip()
    if (
        not text
        or "/" in text
        or "\\" in text
        or ":" in text
        or ".." in text
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in text)
    ):
        stem = sanitize_filename(f"{fallback_prefix}_{index}", default=f"{fallback_prefix}_{index}")
        ext = default_ext
    else:
        p = Path(text)
        ext_cand = p.suffix.lower()
        ext = ext_cand if ext_cand in allowed_exts else default_ext
        stem = sanitize_filename(p.stem, default=f"{fallback_prefix}_{index}")

    candidate = f"{stem}{ext}"
    counter = 2
    while candidate.lower() in used_lower:
        candidate = f"{stem}_{counter}{ext}"
        counter += 1
    used_lower.add(candidate.lower())
    return candidate


def _resolve_confined_child(subfolder: Path, safe_name: str) -> Path:
    """Resolve `subfolder / safe_name` and fail closed if it ever escapes `subfolder`."""
    if (
        not safe_name
        or "/" in safe_name
        or "\\" in safe_name
        or ":" in safe_name
        or ".." in safe_name
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in safe_name)
    ):
        raise _ApiError(500, "Nom de fichier de sortie invalide.")
    base_resolved = subfolder.resolve(strict=False)
    target = (base_resolved / safe_name).resolve(strict=False)
    if target.parent != base_resolved:
        raise _ApiError(500, "Chemin de sortie hors du dossier autorisé.")
    return target


class _ApiError(Exception):
    def __init__(self, status: int, detail: str) -> None:
        super().__init__(detail)
        self.status = status
        self.detail = detail


def _get_convert():
    import engine_convert

    return engine_convert


def _get_ocr():
    import engine_ocr

    return engine_ocr


def _pack_zip(files: list[tuple[str, bytes]]) -> bytes:
    """Bundle `(filename, bytes)` pairs into an in-memory ZIP archive (100% stdlib, anti-Zip-Slip)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in files:
            if (
                not isinstance(name, str)
                or not name.strip()
                or "/" in name
                or "\\" in name
                or ":" in name
                or ".." in name
                or name.startswith(".")
                or name.split(".", 1)[0].rstrip(" ").upper() in _RESERVED_DOS_NAMES
                or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
            ):
                raise ValueError("Nom d'entrée ZIP non autorisé.")
            zf.writestr(name, data)
    return buf.getvalue()


def _detect_libreoffice_fast() -> bool:
    """Fast stdlib check for local LibreOffice without importing fitz."""
    for candidate in (
        r"C:\Program Files\LibreOffice\program\soffice.com",
        r"C:\Program Files\LibreOffice\program\soffice.exe",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.com",
        r"C:\Program Files (x86)\LibreOffice\program\soffice.exe",
    ):
        if os.path.isfile(candidate):
            return True
    return shutil.which("soffice") is not None


def _run_parent_ocr_if_needed(
    server: PdfDreamerServer,
    pdf_bytes: bytes,
    *,
    mode: str,
    use_ocr: bool,
    ocr_lang: str,
    page_indices: list[int] | None = None,
) -> dict[str, Any] | None:
    """Collect PNGs from AppContainer sandbox in batches, run WinRT OCR in parent, map back to page coords."""
    if not use_ocr:
        return None
    ocr_mod = _get_ocr()
    clean_lang = ocr_mod.validate_ocr_lang(ocr_lang)
    if page_indices is None:
        insp_meta, _ = server.sandbox_call("inspect_pdf", {}, [pdf_bytes])
        try:
            page_count = int(insp_meta.get("page_count") or 0)
        except (TypeError, ValueError) as exc:
            raise _ApiError(502, "Nombre de pages OCR invalide reçu depuis la sandbox.") from exc
        if page_count < 0:
            raise _ApiError(502, "Nombre de pages OCR invalide reçu depuis la sandbox.")
        if page_count > _MAX_OCR_PAGES:
            raise _ApiError(413, f"OCR local plafonné à {_MAX_OCR_PAGES} pages par opération.")
        target_indices = list(range(page_count))
    else:
        seen_idx: set[int] = set()
        target_indices = []
        for raw_i in page_indices:
            idx = int(raw_i)
            if idx >= 0 and idx not in seen_idx:
                seen_idx.add(idx)
                target_indices.append(idx)
                if len(target_indices) > _MAX_OCR_PAGES:
                    raise _ApiError(413, f"OCR local plafonné à {_MAX_OCR_PAGES} pages par opération.")

    precomputed: dict[str, Any] = {}
    import subprocess

    processed_total = 0
    for start in range(0, len(target_indices), 32):
        batch = target_indices[start : start + 32]
        batch_set = set(batch)
        meta, png_blobs = server.sandbox_call(
            "ocr_collect_pages",
            {"mode": mode, "dpi": 200, "page_indices": batch},
            [pdf_bytes],
        )
        pages_meta = meta.get("pages") or []
        if (
            not isinstance(pages_meta, list)
            or len(pages_meta) != len(png_blobs)
            or len(pages_meta) > len(batch)
        ):
            raise _ApiError(502, "Réponse OCR sandbox hors bornes du lot demandé.")
        for p_meta, png_bytes in zip(pages_meta, png_blobs):
            if not isinstance(p_meta, dict) or "page" not in p_meta:
                raise _ApiError(502, "Métadonnées de page OCR invalides.")
            try:
                p_num = int(p_meta["page"])
                raw_rect = p_meta["rect"]
                if not isinstance(raw_rect, (list, tuple)) or len(raw_rect) != 4:
                    raise ValueError("rect")
                rect_tuple = (
                    float(raw_rect[0]),
                    float(raw_rect[1]),
                    float(raw_rect[2]),
                    float(raw_rect[3]),
                )
                pix_w = int(p_meta["pix_width"])
                pix_h = int(p_meta["pix_height"])
                if pix_w <= 0 or pix_h <= 0:
                    raise ValueError("dims")
            except (KeyError, TypeError, ValueError) as exc:
                raise _ApiError(502, "Métadonnées de page OCR invalides.") from exc
            if p_num not in batch_set or str(p_num) in precomputed:
                raise _ApiError(502, "Page OCR inattendue ou dupliquée reçue depuis la sandbox.")
            processed_total += 1
            if processed_total > _MAX_OCR_PAGES:
                raise _ApiError(413, f"OCR local plafonné à {_MAX_OCR_PAGES} pages par opération.")
            _validate_ocr_png_bytes(png_bytes)
            try:
                raw_ocr = ocr_mod.ocr_png_bytes(png_bytes, lang=clean_lang)
            except subprocess.TimeoutExpired as exc:
                raise _ApiError(504, "Délai dépassé pour l'OCR local Windows.") from exc
            except (RuntimeError, OSError, json.JSONDecodeError) as exc:
                raise _ApiError(503, f"Erreur OCR local Windows : {exc}") from exc
            mapped = ocr_mod.map_ocr_pixels_to_page_rect(
                raw_ocr,
                rect_tuple,
                pix_w,
                pix_h,
            )
            precomputed[str(p_num)] = mapped
    return precomputed


class _SessionState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.mutation_lock = threading.Lock()
        self.pdf_bytes: bytes | None = None
        self.filename: str = "document.pdf"
        self.source_path: Path | None = None
        self.dirty: bool = False
        self.last_proof: dict[str, Any] | None = None
        self.last_action_suffix: str = "traite"
        self.locked_pdf_bytes: bytes | None = None
        self.locked_filename: str = "document.pdf"
        self.locked_source_path: Path | None = None

    def clear_locked(self) -> None:
        self.locked_pdf_bytes = None
        self.locked_filename = "document.pdf"
        self.locked_source_path = None

    def clear(self) -> None:
        self.pdf_bytes = None
        self.filename = "document.pdf"
        self.source_path = None
        self.dirty = False
        self.last_proof = None
        self.last_action_suffix = "traite"
        self.clear_locked()


def _snapshot_loaded_pdf(state: _SessionState) -> tuple[bytes, str, Path | None]:
    with state.lock:
        if state.pdf_bytes is None:
            if state.locked_pdf_bytes is not None:
                raise _ApiError(423, "Ce PDF est protégé par mot de passe.")
            raise _ApiError(404, "Aucun PDF chargé.")
        return state.pdf_bytes, state.filename, state.source_path


def _write_exclusive(target: Path, data: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with target.open("xb") as fh:
            fh.write(data)
    except FileExistsError as exc:
        raise _ApiError(
            409,
            "Écrasement refusé : choisis un nouveau nom sans écraser de fichier existant.",
        ) from exc


def _save_bytes_non_overwriting(
    data: bytes,
    stem: str,
    tag: str,
    ext: str,
    save_mode: str,
    source_path: Path | None,
    filetypes: list[tuple[str, str]] | None = None,
) -> Path | None:
    """Write `data` to `default_folder` or Windows Save As without overwriting any existing file."""
    out_dir = ensure_default_output_dir()
    if save_mode == "save_as":
        suggested = unique_non_overwriting_path(
            out_dir,
            stem,
            tag,
            ext,
            forbidden_paths={source_path} if source_path else None,
        ).name
        chosen = pick_save_path_windows(
            out_dir,
            suggested,
            filetypes=filetypes or [("Documents PDF", "*.pdf")],
            default_ext=ext,
        )
        if chosen is None:
            return None
        if is_forbidden_overwrite(chosen, source_path):
            raise _ApiError(
                409,
                "Écrasement refusé : choisis un nouveau nom sans écraser de fichier existant.",
            )
        _write_exclusive(chosen, data)
        return chosen

    if save_mode != "default_folder":
        raise _ApiError(400, f"Mode d'enregistrement invalide : {save_mode}")

    target = unique_non_overwriting_path(
        out_dir,
        stem,
        tag,
        ext,
        forbidden_paths={source_path} if source_path else None,
    )
    _write_exclusive(target, data)
    return target


def _parse_multipart(content_type: str, body: bytes) -> list[tuple[str, str | None, bytes]]:
    from email.parser import BytesParser
    from email.policy import default as email_default_policy

    header = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("latin-1", errors="ignore")
    msg = BytesParser(policy=email_default_policy).parsebytes(header + body)
    if not msg.is_multipart():
        return []
    parts: list[tuple[str, str | None, bytes]] = []
    for part in msg.iter_parts():
        name = part.get_param("name", header="content-disposition") or ""
        filename = part.get_filename()
        payload = part.get_payload(decode=True)
        if payload is None:
            raw_txt = part.get_payload()
            payload = raw_txt.encode("utf-8") if isinstance(raw_txt, str) else b""
        parts.append((name, filename, payload))
    return parts


class PdfDreamerServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        *,
        session_token: str,
        bound_port: int = 0,
        initial_pdf_path: Path | None = None,
        shutdown_callback: Callable[[], None] | None = None,
    ) -> None:
        self.session_token = session_token
        self.shutdown_callback = shutdown_callback
        self.doc_state = _SessionState()
        self.pdf_sandbox = SandboxedPdfBridge(BASE_DIR)
        self._hb_lock = threading.Lock()
        self._hb_info = {"client_seen": False, "last_ts": time.monotonic()}

        super().__init__(("127.0.0.1", bound_port), _PdfDreamerHandler)
        self.bound_port = int(self.server_address[1])

        if initial_pdf_path is not None and initial_pdf_path.is_file():
            try:
                if initial_pdf_path.stat().st_size <= MAX_PDF_BYTES:
                    raw = initial_pdf_path.read_bytes()
                    clean_name = f"{sanitize_filename(initial_pdf_path.name)}.pdf"
                    resolved_src = initial_pdf_path.resolve(strict=False)
                    if self.inspect_pdf_bytes(raw):
                        self.doc_state.locked_pdf_bytes = raw
                        self.doc_state.locked_filename = clean_name
                        self.doc_state.locked_source_path = resolved_src
                    else:
                        self.doc_state.pdf_bytes = raw
                        self.doc_state.filename = clean_name
                        self.doc_state.source_path = resolved_src
                        self.doc_state.dirty = False
            except (OSError, _ApiError, SandboxError, TimeoutError):
                self.doc_state.clear()

    def sandbox_call(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        blobs: list[bytes] | None = None,
        timeout: float = 60.0,
    ) -> tuple[dict[str, Any], list[bytes]]:
        try:
            return self.pdf_sandbox.call(op, params=params, blobs=blobs, timeout=timeout)
        except TimeoutError as exc:
            raise _ApiError(504, str(exc)) from exc
        except SandboxError as exc:
            raise _ApiError(503, f"Sandbox PDF indisponible : {exc}") from exc

    def inspect_pdf_bytes(self, raw: bytes) -> bool:
        """Validate raw PDF bytes strictly inside the AppContainer sandbox."""
        if len(raw) > MAX_PDF_BYTES:
            raise _ApiError(413, "Le PDF dépasse la limite de 150 Mo.")
        if len(raw) < 8 or b"%PDF-" not in raw[:1024]:
            raise _ApiError(400, "Ce fichier n'est pas un PDF valide.")
        try:
            meta, _ = self.sandbox_call("inspect_pdf", {}, [raw])
        except (ValueError, TypeError) as exc:
            raise _ApiError(400, str(exc)) from exc
        return bool(meta.get("needs_pass", False))

    def get_doc_info(self, pdf_bytes: bytes, filename: str) -> dict[str, Any]:
        info, _ = self.sandbox_call("get_doc_info", {"filename": filename}, [pdf_bytes])
        return info

    def warmup_sandbox(self) -> None:
        self.pdf_sandbox.warmup()

    def server_close(self) -> None:
        try:
            self.pdf_sandbox.close()
        finally:
            super().server_close()

    def touch_heartbeat(self) -> None:
        with self._hb_lock:
            self._hb_info["client_seen"] = True
            self._hb_info["last_ts"] = time.monotonic()

    def get_heartbeat_status(self) -> tuple[bool, float]:
        with self._hb_lock:
            return bool(self._hb_info["client_seen"]), max(
                0.0, time.monotonic() - float(self._hb_info["last_ts"])
            )

    def clear_session(self) -> None:
        with self.doc_state.lock:
            self.doc_state.clear()


class _PdfDreamerHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: PdfDreamerServer

    def log_message(self, format: str, *args: Any) -> None:
        # Zero trace on stdout/stderr/disk
        return

    def _send_raw(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        for k, v in security_headers().items():
            self.send_header(k, v)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send_raw(status, "application/json; charset=utf-8", raw, extra_headers)

    def _read_body_bounded(self, max_bytes: int) -> bytes:
        te = (self.headers.get("transfer-encoding") or "").lower()
        if "chunked" in te:
            chunks: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(4096)
                if not line:
                    self.close_connection = True
                    raise _ApiError(400, "Corps chunked incomplet.")
                if len(line) >= 4096 and not line.endswith(b"\n"):
                    self.close_connection = True
                    raise _ApiError(400, "En-tête chunk trop long.")
                size_hex = line.split(b";", 1)[0].strip()
                if not _CHUNK_HEX_RE.match(size_hex):
                    self.close_connection = True
                    raise _ApiError(400, "Taille de chunk invalide.")
                chunk_len = int(size_hex, 16)
                if chunk_len == 0:
                    for _ in range(32):
                        tr = self.rfile.readline(4096)
                        if not tr:
                            self.close_connection = True
                            raise _ApiError(400, "Fin de corps chunked incomplète.")
                        if tr in (b"\r\n", b"\n"):
                            break
                    else:
                        self.close_connection = True
                        raise _ApiError(400, "Trop de trailers HTTP.")
                    break
                total += chunk_len
                if total > max_bytes:
                    self.close_connection = True
                    raise _ApiError(413, "Le volume envoyé dépasse la limite de 150 Mo.")
                rem_chunk = chunk_len
                while rem_chunk > 0:
                    part = self.rfile.read(min(rem_chunk, 1024 * 1024))
                    if not part:
                        self.close_connection = True
                        raise _ApiError(400, "Corps chunked tronqué.")
                    chunks.append(part)
                    rem_chunk -= len(part)
                crlf = self.rfile.readline(4)
                if crlf not in (b"\r\n", b"\n"):
                    self.close_connection = True
                    raise _ApiError(400, "Séparateur chunk invalide.")
            return b"".join(chunks)

        cl_raw = self.headers.get("content-length")
        if not cl_raw:
            return b""
        try:
            length = int(cl_raw)
        except ValueError as exc:
            self.close_connection = True
            raise _ApiError(400, "En-tête Content-Length invalide.") from exc
        if length < 0:
            self.close_connection = True
            raise _ApiError(400, "En-tête Content-Length invalide.")
        if length > max_bytes:
            self.close_connection = True
            raise _ApiError(413, "Le PDF dépasse la limite de 150 Mo.")
        chunks = []
        remaining = length
        while remaining > 0:
            part = self.rfile.read(min(remaining, 1024 * 1024))
            if not part:
                self.close_connection = True
                raise _ApiError(400, "Corps de requête tronqué.")
            chunks.append(part)
            remaining -= len(part)
        return b"".join(chunks)

    def _read_json(self, max_bytes: int = 8 * 1024 * 1024) -> dict[str, Any]:
        raw = self._read_body_bounded(max_bytes)
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise _ApiError(400, "JSON invalide.") from exc
        if not isinstance(data, dict):
            raise _ApiError(400, "Corps JSON attendu.")
        return data

    def _dispatch(self, method: str) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)

        err_status, err_detail, set_cookie = check_http_security(
            method=method,
            path=path,
            query_params=query,
            headers=self.headers,
            session_token=self.server.session_token,
            bound_port=self.server.bound_port,
        )
        if err_status is not None:
            self._send_json(err_status, {"detail": err_detail})
            return

        extra_hdrs = (
            {"Set-Cookie": session_cookie_header(self.server.session_token)}
            if set_cookie
            else None
        )

        try:
            if method == "GET":
                self._handle_get(path, query, extra_hdrs)
            elif method == "POST":
                self._handle_post(path)
            else:
                self._send_json(405, {"detail": "Méthode non autorisée."})
        except _ApiError as exc:
            self._send_json(exc.status, {"detail": exc.detail})
        except Exception:
            self._send_json(500, {"detail": "Erreur interne du serveur local."})

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def _handle_get(
        self,
        path: str,
        query: dict[str, list[str]],
        extra_hdrs: dict[str, str] | None,
    ) -> None:
        if path == "/":
            self.server.touch_heartbeat()
            data = (STATIC_DIR / "index.html").read_bytes()
            self._send_raw(200, "text/html; charset=utf-8", data, extra_hdrs)
            return

        if path == "/favicon.ico":
            if ICO_PATH.is_file():
                self._send_raw(200, "image/x-icon", ICO_PATH.read_bytes())
            else:
                self._send_json(404, {"detail": "Icône absente."})
            return

        if path.startswith("/static/"):
            rel = unquote(path[len("/static/") :]).lstrip("/\\")
            if "\x00" in rel:
                self._send_json(400, {"detail": "Chemin statique invalide."})
                return
            static_root = STATIC_DIR.resolve()
            try:
                candidate = (static_root / rel).resolve(strict=False)
            except ValueError:
                self._send_json(400, {"detail": "Chemin statique invalide."})
                return
            if not candidate.is_relative_to(static_root) or not candidate.is_file():
                self._send_json(404, {"detail": "Ressource introuvable."})
                return
            ct = _CONTENT_TYPES.get(candidate.suffix.lower(), "application/octet-stream")
            self._send_raw(200, ct, candidate.read_bytes())
            return

        if path == "/api/ping":
            self._send_json(
                200,
                {
                    "ok": True,
                    "app": "PDF Dreamer",
                    "version": "0.1.0",
                    "sandbox": "AppContainer",
                    "libreoffice_available": _detect_libreoffice_fast(),
                },
            )
            return

        if path == "/api/doc/info":
            state = self.server.doc_state
            with state.lock:
                if state.pdf_bytes is None:
                    if state.locked_pdf_bytes is not None:
                        self._send_json(
                            423,
                            {
                                "locked": True,
                                "filename": state.locked_filename,
                                "detail": "Ce PDF est protégé par mot de passe.",
                            },
                        )
                        return
                    raise _ApiError(404, "Aucun PDF chargé en mémoire.")
                pdf_bytes = state.pdf_bytes
                filename = state.filename
                dirty = state.dirty
                last_proof = state.last_proof
            info = self.server.get_doc_info(pdf_bytes, filename=filename)
            payload = {
                **info,
                "dirty": dirty,
                "last_proof": last_proof,
            }
            self._send_json(200, payload)
            return

        if path == "/api/annotate/fields":
            pdf_bytes, _, _ = _snapshot_loaded_pdf(self.server.doc_state)
            meta, _ = self.server.sandbox_call("list_form_fields", {}, [pdf_bytes])
            self._send_json(200, {"fields": meta.get("fields") or []})
            return

        m = _PAGE_RENDER_RE.match(path)
        if m:
            page_idx = int(m.group(1))
            dpi_raw = (query.get("dpi") or ["144"])[0]
            try:
                dpi = int(dpi_raw)
            except ValueError as exc:
                raise _ApiError(400, "DPI invalide.") from exc
            pdf_bytes, _, _ = _snapshot_loaded_pdf(self.server.doc_state)
            try:
                _, blobs = self.server.sandbox_call(
                    "render_page_png", {"page_index": page_idx, "dpi": dpi}, [pdf_bytes]
                )
                png_bytes = blobs[0]
            except IndexError as exc:
                raise _ApiError(404, str(exc)) from exc
            except (ValueError, TypeError) as exc:
                raise _ApiError(400, str(exc)) from exc
            self._send_raw(200, "image/png", png_bytes)
            return

        if path == "/api/doc/download":
            state = self.server.doc_state
            with state.lock:
                if state.pdf_bytes is None:
                    if state.locked_pdf_bytes is not None:
                        raise _ApiError(423, "Ce PDF est protégé par mot de passe.")
                    raise _ApiError(404, "Aucun PDF chargé.")
                pdf_bytes = state.pdf_bytes
                stem = sanitize_filename(state.filename)
                tag = sanitize_filename(state.last_action_suffix or "traite", default="traite")
            out_name = f"{stem}_{tag}.pdf"
            self._send_raw(
                200,
                "application/pdf",
                pdf_bytes,
                {"Content-Disposition": f'attachment; filename="{out_name}"'},
            )
            return

        raise _ApiError(404, "Route inconnue.")

    def _handle_post(self, path: str) -> None:
        state = self.server.doc_state

        if path == "/api/heartbeat":
            self._read_body_bounded(4096)
            self.server.touch_heartbeat()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/shutdown":
            self._read_body_bounded(4096)
            self.server.clear_session()
            if self.server.shutdown_callback is not None:
                threading.Timer(0.1, self.server.shutdown_callback).start()
            self._send_json(200, {"ok": True})
            return

        if path == "/api/doc/open":
            ct = (self.headers.get("content-type") or "").lower()
            if "multipart/form-data" in ct:
                body = self._read_body_bounded(MAX_PDF_BYTES + 2 * 1024 * 1024)
                parts = _parse_multipart(self.headers.get("content-type") or "", body)
                file_item = next(((fn, data) for nm, fn, data in parts if nm == "file"), None)
                if file_item is None:
                    raise _ApiError(400, "Aucun fichier PDF reçu.")
                raw_name, raw = file_item[0] or "document.pdf", file_item[1]
            else:
                raw = self._read_body_bounded(MAX_PDF_BYTES)
                raw_name = unquote(self.headers.get("x-pdfd-filename") or "document.pdf")

            clean_name = f"{sanitize_filename(raw_name)}.pdf"
            with state.mutation_lock:
                needs_pass = self.server.inspect_pdf_bytes(raw)
                if needs_pass:
                    with state.lock:
                        state.clear()
                        state.locked_pdf_bytes = raw
                        state.locked_filename = clean_name
                        state.locked_source_path = None
                    self._send_json(
                        423,
                        {
                            "locked": True,
                            "filename": clean_name,
                            "detail": "Ce PDF est protégé par mot de passe.",
                        },
                    )
                    return

                info = self.server.get_doc_info(raw, filename=clean_name)
                with state.lock:
                    state.clear_locked()
                    state.pdf_bytes = raw
                    state.filename = clean_name
                    state.source_path = None
                    state.dirty = False
                    state.last_proof = None
                    state.last_action_suffix = "traite"
            self._send_json(200, {**info, "dirty": False})
            return

        if path == "/api/doc/unlock":
            req = self._read_json(max_bytes=16 * 1024)
            password = str(req.get("password") or "")
            with state.mutation_lock:
                with state.lock:
                    locked_bytes = state.locked_pdf_bytes
                    locked_fn = state.locked_filename
                    locked_src = state.locked_source_path
                if locked_bytes is None:
                    raise _ApiError(404, "Aucun PDF verrouillé en attente.")
                try:
                    _, blobs = self.server.sandbox_call(
                        "unlock_pdf", {"password": password}, [locked_bytes]
                    )
                    unlocked = blobs[0]
                except ValueError as exc:
                    raise _ApiError(401, str(exc)) from exc
                if len(unlocked) > MAX_PDF_BYTES:
                    raise _ApiError(413, "Le PDF déverrouillé dépasse la limite de 150 Mo.")
                if self.server.inspect_pdf_bytes(unlocked):
                    raise _ApiError(401, "Le PDF reste verrouillé.")
                info = self.server.get_doc_info(unlocked, filename=locked_fn)
                with state.lock:
                    state.pdf_bytes = unlocked
                    state.filename = locked_fn
                    state.source_path = locked_src
                    state.clear_locked()
                    state.dirty = True
                    state.last_proof = None
                    state.last_action_suffix = "deverrouille"
            self._send_json(
                200,
                {**info, "dirty": True, "unlocked": True},
            )
            return

        if path == "/api/doc/close":
            self._read_body_bounded(4096)
            self.server.clear_session()
            self._send_json(200, {"ok": True, "closed": True})
            return

        if path == "/api/redact/search":
            req = self._read_json()
            query = str(req.get("query") or "")
            patterns = list(req.get("patterns") or [])
            if not query.strip() and not patterns:
                raise _ApiError(400, "Saisis un texte ou coche au moins un motif.")
            pdf_bytes, _, _ = _snapshot_loaded_pdf(state)
            use_ocr = bool(req.get("use_ocr", False))
            ocr_lang = str(req.get("ocr_lang") or "fr-FR")
            page_indices = req.get("page_indices")
            try:
                precomputed_ocr = _run_parent_ocr_if_needed(
                    self.server,
                    pdf_bytes,
                    mode="search",
                    use_ocr=use_ocr,
                    ocr_lang=ocr_lang,
                    page_indices=page_indices,
                )
                res, _ = self.server.sandbox_call(
                    "redact_search",
                    {
                        "query": query,
                        "pattern_names": patterns,
                        "case_sensitive": bool(req.get("case_sensitive", False)),
                        "use_ocr": use_ocr,
                        "ocr_lang": ocr_lang,
                        "page_indices": page_indices,
                        "precomputed_ocr": precomputed_ocr,
                    },
                    [pdf_bytes],
                )
            except (ValueError, TypeError) as exc:
                raise _ApiError(400, str(exc)) from exc
            self._send_json(200, res)
            return

        if path == "/api/redact/apply":
            req = self._read_json()
            zones = req.get("zones") or []
            if not isinstance(zones, list):
                raise _ApiError(400, "Format de zones invalide.")
            for z in zones:
                if not isinstance(z, dict) or "page" not in z:
                    raise _ApiError(400, "Zone de caviardage mal formée.")
                rn = z.get("rect_norm")
                if not isinstance(rn, list) or len(rn) != 4:
                    raise _ApiError(400, "Zone de caviardage mal formée.")
            raw_dpi = req.get("flatten_dpi", 220)
            if isinstance(raw_dpi, bool) or raw_dpi is None:
                raise _ApiError(400, "Résolution d'aplatissement invalide.")
            try:
                flatten_dpi = int(raw_dpi)
            except (TypeError, ValueError) as exc:
                raise _ApiError(400, "Résolution d'aplatissement invalide.") from exc
            terms_raw = req.get("targeted_terms") or []
            if not isinstance(terms_raw, list):
                raise _ApiError(400, "Liste de termes ciblés invalide.")

            with state.mutation_lock:
                pdf_bytes, filename, _ = _snapshot_loaded_pdf(state)
                try:
                    meta, blobs = self.server.sandbox_call(
                        "redact_apply",
                        {
                            "zones": zones,
                            "fill": str(req.get("fill") or "black"),
                            "overlay_text": str(req.get("overlay_text") or ""),
                            "purge_metadata": bool(req.get("purge_metadata", True)),
                            "flatten_mode": str(req.get("flatten_mode") or "none"),
                            "flatten_dpi": flatten_dpi,
                            "targeted_terms": terms_raw,
                        },
                        [pdf_bytes],
                    )
                    out_bytes = blobs[0]
                    proof = meta["proof"]
                except (ValueError, TypeError) as exc:
                    raise _ApiError(400, str(exc)) from exc
                if len(out_bytes) > MAX_PDF_BYTES:
                    raise _ApiError(413, "Document résultant supérieur à 150 Mo.")
                info = self.server.get_doc_info(out_bytes, filename=filename)
                with state.lock:
                    state.pdf_bytes = out_bytes
                    state.dirty = True
                    state.last_proof = proof
                    state.last_action_suffix = "caviarde"
            self._send_json(
                200,
                {**info, "dirty": True, "proof": proof},
            )
            return

        if path == "/api/redact/scrub-metadata":
            self._read_body_bounded(4096)
            with state.mutation_lock:
                pdf_bytes, filename, _ = _snapshot_loaded_pdf(state)
                meta, blobs = self.server.sandbox_call("scrub_metadata", {}, [pdf_bytes])
                out_bytes = blobs[0]
                report = meta["scrub_report"]
                if len(out_bytes) > MAX_PDF_BYTES:
                    raise _ApiError(413, "Document résultant supérieur à 150 Mo.")
                info = self.server.get_doc_info(out_bytes, filename=filename)
                with state.lock:
                    state.pdf_bytes = out_bytes
                    state.dirty = True
                    state.last_action_suffix = "purge"
            self._send_json(200, {**info, "dirty": True, "scrub_report": report})
            return

        if path == "/api/pages/apply":
            req = self._read_json()
            ops = req.get("ops")
            if not isinstance(ops, list):
                raise _ApiError(400, "Liste d'opérations invalide.")
            with state.mutation_lock:
                pdf_bytes, filename, _ = _snapshot_loaded_pdf(state)
                try:
                    _, blobs = self.server.sandbox_call("apply_page_ops", {"ops": ops}, [pdf_bytes])
                    out_bytes = blobs[0]
                except (ValueError, IndexError, KeyError, TypeError) as exc:
                    raise _ApiError(400, str(exc)) from exc
                if len(out_bytes) > MAX_PDF_BYTES:
                    raise _ApiError(413, "Document résultant supérieur à 150 Mo.")
                info = self.server.get_doc_info(out_bytes, filename=filename)
                with state.lock:
                    state.pdf_bytes = out_bytes
                    state.dirty = True
                    state.last_proof = None
                    state.last_action_suffix = "pages"
            self._send_json(200, {**info, "dirty": True})
            return

        if path == "/api/pages/merge":
            ct = (self.headers.get("content-type") or "").lower()
            uploaded_blobs: list[bytes] = []
            first_name = "fusion"
            if "multipart/form-data" in ct:
                body = self._read_body_bounded(MAX_PDF_BYTES + 2 * 1024 * 1024)
                parts = _parse_multipart(self.headers.get("content-type") or "", body)
                pos_vals = [d.decode("utf-8", errors="ignore") for nm, _, d in parts if nm == "position"]
                position = (pos_vals[0] if pos_vals else "append").strip().lower()
                if position not in {"append", "prepend", "replace"}:
                    raise _ApiError(400, "Position de fusion invalide.")
                file_parts = [(fn, d) for nm, fn, d in parts if nm == "files"]
                if not file_parts:
                    raise _ApiError(400, "Aucun PDF à fusionner.")
                with state.lock:
                    existing_len = 0 if (state.pdf_bytes is None or position == "replace") else len(state.pdf_bytes)
                remaining = MAX_PDF_BYTES - existing_len
                for idx, (fname, blob) in enumerate(file_parts):
                    remaining -= len(blob)
                    if remaining < 0:
                        raise _ApiError(413, "Volume total trop élevé (> 150 Mo).")
                    if self.server.inspect_pdf_bytes(blob):
                        safe_fn = sanitize_filename(fname or "ajoute", default="ajoute")
                        raise _ApiError(400, f"Le PDF '{safe_fn}' est protégé par mot de passe : déverrouille-le d'abord.")
                    uploaded_blobs.append(blob)
                    if idx == 0 and fname:
                        first_name = sanitize_filename(fname, default="fusion")
            else:
                position = (self.headers.get("x-pdfd-position") or "append").lower()
                if position not in {"append", "prepend", "replace"}:
                    raise _ApiError(400, "Position de fusion invalide.")
                with state.lock:
                    existing_len = 0 if (state.pdf_bytes is None or position == "replace") else len(state.pdf_bytes)
                budget = MAX_PDF_BYTES - existing_len
                if budget <= 0:
                    raise _ApiError(413, "Volume cumulé supérieur à 150 Mo.")
                blob = self._read_body_bounded(budget)
                if self.server.inspect_pdf_bytes(blob):
                    raise _ApiError(400, "Ce PDF est protégé par mot de passe : déverrouille-le d'abord.")
                uploaded_blobs.append(blob)
                raw_name = unquote(self.headers.get("x-pdfd-filename") or "fusion.pdf")
                first_name = sanitize_filename(raw_name, default="fusion")

            with state.mutation_lock:
                with state.lock:
                    cur_pdf = state.pdf_bytes
                    cur_name = state.filename
                    cur_src = state.source_path
                if cur_pdf is None or position == "replace":
                    sequence = uploaded_blobs
                    new_name = f"{first_name}.pdf"
                    new_src = None
                elif position == "prepend":
                    sequence = [*uploaded_blobs, cur_pdf]
                    new_name = cur_name
                    new_src = cur_src
                else:
                    sequence = [cur_pdf, *uploaded_blobs]
                    new_name = cur_name
                    new_src = cur_src
                try:
                    _, blobs = self.server.sandbox_call("merge_pdfs", {}, sequence)
                    out_bytes = blobs[0]
                except ValueError as exc:
                    raise _ApiError(400, str(exc)) from exc
                if len(out_bytes) > MAX_PDF_BYTES:
                    raise _ApiError(413, "Document fusionné supérieur à 150 Mo.")
                info = self.server.get_doc_info(out_bytes, filename=new_name)
                with state.lock:
                    state.clear_locked()
                    state.pdf_bytes = out_bytes
                    state.filename = new_name
                    state.source_path = new_src
                    state.dirty = True
                    state.last_proof = None
                    state.last_action_suffix = "fusion"
            self._send_json(200, {**info, "dirty": True})
            return

        if path == "/api/pages/extract":
            req = self._read_json()
            indices = req.get("indices") or []
            save_mode = str(req.get("save_mode") or "default_folder")
            with state.mutation_lock:
                pdf_bytes, filename, source_path = _snapshot_loaded_pdf(state)
                stem = sanitize_filename(filename)
                try:
                    _, blobs = self.server.sandbox_call(
                        "extract_pages", {"indices": indices}, [pdf_bytes]
                    )
                    extracted = blobs[0]
                except (ValueError, IndexError, TypeError) as exc:
                    raise _ApiError(400, str(exc)) from exc
                if save_mode == "load_in_editor":
                    info = self.server.get_doc_info(extracted, filename=filename)
                    with state.lock:
                        state.pdf_bytes = extracted
                        state.dirty = True
                        state.last_proof = None
                        state.last_action_suffix = "extrait"
                    self._send_json(200, {**info, "dirty": True, "mode": "load_in_editor"})
                    return

            saved = _save_bytes_non_overwriting(extracted, stem, "extrait", ".pdf", save_mode, source_path)
            if saved is None:
                self._send_json(200, {"canceled": True})
                return
            self._send_json(200, {"saved_path": str(saved), "filename": saved.name, "bytes": len(extracted)})
            return

        if path == "/api/pages/split":
            req = self._read_json()
            mode = str(req.get("mode") or "every_page")
            ranges_spec = str(req.get("ranges_spec") or "")
            output_mode = str(req.get("output_mode") or "default_folder")
            if output_mode not in {"default_folder", "zip_download"}:
                raise _ApiError(400, "Mode de sortie invalide.")
            pdf_bytes, filename, _ = _snapshot_loaded_pdf(state)
            stem = sanitize_filename(filename)
            try:
                meta, blobs = self.server.sandbox_call(
                    "split_pdf",
                    {"mode": mode, "ranges_spec": ranges_spec, "base_stem": stem},
                    [pdf_bytes],
                )
                raw_parts = list(zip(meta.get("filenames") or [], blobs))
                used_names: set[str] = set()
                parts = [
                    (
                        _sanitize_worker_output_filename(
                            raw_fn,
                            allowed_exts=_SPLIT_ALLOWED_EXTS,
                            fallback_prefix=f"{stem}_part",
                            index=idx,
                            default_ext=".pdf",
                            used_lower=used_names,
                        ),
                        data,
                    )
                    for idx, (raw_fn, data) in enumerate(raw_parts, start=1)
                ]
            except ValueError as exc:
                raise _ApiError(400, str(exc)) from exc

            if output_mode == "zip_download":
                zbytes = _pack_zip(parts)
                self._send_raw(
                    200,
                    "application/zip",
                    zbytes,
                    {"Content-Disposition": f'attachment; filename="{stem}_decoupe.zip"'},
                )
                return

            out_dir = ensure_default_output_dir()
            subfolder = unique_subfolder(out_dir, f"{stem}_decoupe")
            saved_names: list[str] = []
            for fname, data in parts:
                target = _resolve_confined_child(subfolder, fname)
                _write_exclusive(target, data)
                saved_names.append(fname)
            self._send_json(200, {"folder": str(subfolder), "files": saved_names, "count": len(saved_names)})
            return

        if path == "/api/annotate/apply":
            req = self._read_json()
            annotations = req.get("annotations") or []
            form_updates = req.get("form_updates") or []
            flatten = bool(req.get("flatten", False))
            if not isinstance(annotations, list) or not isinstance(form_updates, list):
                raise _ApiError(400, "Format d'annotations ou de formulaires invalide.")
            with state.mutation_lock:
                pdf_bytes, filename, _ = _snapshot_loaded_pdf(state)
                try:
                    meta, blobs = self.server.sandbox_call(
                        "apply_annotations_and_forms",
                        {
                            "annotations": annotations,
                            "form_updates": form_updates,
                            "flatten": flatten,
                        },
                        [pdf_bytes],
                    )
                    out_bytes = blobs[0]
                    report = meta["report"]
                except (ValueError, TypeError) as exc:
                    raise _ApiError(400, str(exc)) from exc
                if flatten and not report.get("bake_clean"):
                    raise _ApiError(
                        422,
                        "Impossible de figer tous les champs ou annotations sur ce PDF.",
                    )
                if len(out_bytes) > MAX_PDF_BYTES:
                    raise _ApiError(413, "Document résultant supérieur à 150 Mo.")
                info = self.server.get_doc_info(out_bytes, filename=filename)
                with state.lock:
                    state.pdf_bytes = out_bytes
                    state.dirty = True
                    state.last_proof = None
                    state.last_action_suffix = "annote_fige" if flatten else "annote"
            self._send_json(200, {**info, "dirty": True, "report": report})
            return

        if path == "/api/optimize/compress":
            req = self._read_json(max_bytes=64 * 1024)
            level = str(req.get("level") or "balanced")
            with state.mutation_lock:
                pdf_bytes, filename, _ = _snapshot_loaded_pdf(state)
                try:
                    meta, blobs = self.server.sandbox_call(
                        "compress_pdf", {"level": level}, [pdf_bytes]
                    )
                    out_bytes = blobs[0]
                    stats = meta["stats"]
                except ValueError as exc:
                    raise _ApiError(400, str(exc)) from exc
                if len(out_bytes) > MAX_PDF_BYTES:
                    raise _ApiError(413, "Document résultant supérieur à 150 Mo.")
                info = self.server.get_doc_info(out_bytes, filename=filename)
                with state.lock:
                    state.pdf_bytes = out_bytes
                    state.dirty = True
                    state.last_proof = None
                    state.last_action_suffix = "compresse"
            self._send_json(200, {**info, "dirty": True, "stats": stats})
            return

        if path == "/api/optimize/protect":
            req = self._read_json(max_bytes=64 * 1024)
            user_pw = str(req.get("user_password") or "")
            owner_pw = str(req.get("owner_password") or "")
            allow_print = bool(req.get("allow_print", True))
            allow_copy = bool(req.get("allow_copy", False))
            save_mode = str(req.get("save_mode") or "default_folder")
            pdf_bytes, filename, source_path = _snapshot_loaded_pdf(state)
            stem = sanitize_filename(filename)
            try:
                _, blobs = self.server.sandbox_call(
                    "encrypt_pdf",
                    {
                        "user_password": user_pw,
                        "owner_password": owner_pw,
                        "allow_print": allow_print,
                        "allow_copy": allow_copy,
                    },
                    [pdf_bytes],
                )
                enc_bytes = blobs[0]
            except ValueError as exc:
                raise _ApiError(400, str(exc)) from exc

            saved = _save_bytes_non_overwriting(
                enc_bytes, stem, "protege", ".pdf", save_mode, source_path
            )
            if saved is None:
                self._send_json(200, {"canceled": True})
                return
            self._send_json(
                200,
                {
                    "saved_path": str(saved),
                    "filename": saved.name,
                    "bytes": len(enc_bytes),
                    "encryption": "AES-256",
                },
            )
            return

        if path == "/api/convert/pdf-to-images":
            req = self._read_json(max_bytes=64 * 1024)
            fmt = str(req.get("fmt") or "png")
            dpi = req.get("dpi", 150)
            if isinstance(dpi, bool) or dpi is None:
                raise _ApiError(400, "Résolution DPI invalide.")
            try:
                dpi_int = int(dpi)
            except (TypeError, ValueError) as exc:
                raise _ApiError(400, "Résolution DPI invalide.") from exc
            ranges_spec = str(req.get("ranges_spec") or "")
            output_mode = str(req.get("output_mode") or "default_folder")
            if output_mode not in {"default_folder", "zip_download"}:
                raise _ApiError(400, "Mode de sortie invalide.")
            pdf_bytes, filename, _ = _snapshot_loaded_pdf(state)
            stem = sanitize_filename(filename)
            try:
                meta, blobs = self.server.sandbox_call(
                    "pdf_to_images",
                    {"fmt": fmt, "dpi": dpi_int, "ranges_spec": ranges_spec, "base_stem": stem},
                    [pdf_bytes],
                )
                raw_images = list(zip(meta.get("filenames") or [], blobs))
                default_img_ext = ".jpg" if fmt.lower() in {"jpg", "jpeg"} else ".png"
                used_img_names: set[str] = set()
                images = [
                    (
                        _sanitize_worker_output_filename(
                            raw_fn,
                            allowed_exts=_IMAGE_ALLOWED_EXTS,
                            fallback_prefix=f"{stem}_p",
                            index=idx,
                            default_ext=default_img_ext,
                            used_lower=used_img_names,
                        ),
                        img_data,
                    )
                    for idx, (raw_fn, img_data) in enumerate(raw_images, start=1)
                ]
            except (ValueError, TypeError) as exc:
                raise _ApiError(400, str(exc)) from exc

            if output_mode == "zip_download":
                zbytes = _pack_zip(images)
                self._send_raw(
                    200,
                    "application/zip",
                    zbytes,
                    {"Content-Disposition": f'attachment; filename="{stem}_images.zip"'},
                )
                return

            out_dir = ensure_default_output_dir()
            subfolder = unique_subfolder(out_dir, f"{stem}_images")
            saved_names: list[str] = []
            for fname, img_data in images:
                target = _resolve_confined_child(subfolder, fname)
                _write_exclusive(target, img_data)
                saved_names.append(fname)
            self._send_json(
                200,
                {"folder": str(subfolder), "files": saved_names, "count": len(saved_names)},
            )
            return

        if path == "/api/convert/pdf-to-text":
            req = self._read_json(max_bytes=64 * 1024)
            use_ocr = bool(req.get("use_ocr", False))
            ocr_lang = str(req.get("ocr_lang") or "fr-FR")
            output_mode = str(req.get("output_mode") or "copy")
            if output_mode not in {"copy", "default_folder", "save_as"}:
                raise _ApiError(400, "Mode de sortie texte invalide.")
            pdf_bytes, filename, source_path = _snapshot_loaded_pdf(state)
            stem = sanitize_filename(filename)
            try:
                precomputed_ocr = _run_parent_ocr_if_needed(
                    self.server,
                    pdf_bytes,
                    mode="text",
                    use_ocr=use_ocr,
                    ocr_lang=ocr_lang,
                )
                res, _ = self.server.sandbox_call(
                    "pdf_to_text",
                    {
                        "use_ocr": use_ocr,
                        "ocr_lang": ocr_lang,
                        "precomputed_ocr": precomputed_ocr,
                    },
                    [pdf_bytes],
                )
            except (ValueError, TypeError) as exc:
                raise _ApiError(400, str(exc)) from exc

            if output_mode == "copy":
                self._send_json(200, res)
                return

            txt_bytes = res["text"].encode("utf-8")
            saved = _save_bytes_non_overwriting(
                txt_bytes,
                stem,
                "texte",
                ".txt",
                output_mode,
                source_path,
                filetypes=[("Fichiers texte UTF-8", "*.txt")],
            )
            if saved is None:
                self._send_json(200, {"canceled": True})
                return
            self._send_json(
                200,
                {
                    "saved_path": str(saved),
                    "filename": saved.name,
                    "char_count": res["char_count"],
                    "page_count": res["page_count"],
                    "ocr_pages": res["ocr_pages"],
                },
            )
            return

        if path == "/api/convert/images-to-pdf":
            ct = (self.headers.get("content-type") or "").lower()
            blobs: list[bytes] = []
            first_name = "images"
            if "multipart/form-data" in ct:
                body = self._read_body_bounded(MAX_PDF_BYTES + 2 * 1024 * 1024)
                parts = _parse_multipart(self.headers.get("content-type") or "", body)
                file_parts = [(fn, d) for nm, fn, d in parts if nm in {"files", "file"}]
                if not file_parts:
                    raise _ApiError(400, "Aucune image reçue.")
                total_len = 0
                for idx, (fn, data) in enumerate(file_parts):
                    total_len += len(data)
                    if total_len > MAX_PDF_BYTES:
                        raise _ApiError(413, "Volume d'images supérieur à 150 Mo.")
                    blobs.append(data)
                    if idx == 0 and fn:
                        first_name = fn
            else:
                blob = self._read_body_bounded(MAX_PDF_BYTES)
                if not blob:
                    raise _ApiError(400, "Aucune image reçue.")
                blobs.append(blob)
                first_name = unquote(self.headers.get("x-pdfd-filename") or "images.png")

            clean_stem = sanitize_filename(Path(first_name).stem or first_name, default="images")
            new_name = f"{clean_stem}_images.pdf"
            with state.mutation_lock:
                try:
                    _, out_blobs = self.server.sandbox_call("images_to_pdf", {}, blobs)
                    out_bytes = out_blobs[0]
                except ValueError as exc:
                    msg = str(exc)
                    if "150 Mo" in msg:
                        raise _ApiError(413, msg) from exc
                    raise _ApiError(400, msg) from exc
                info = self.server.get_doc_info(out_bytes, filename=new_name)
                with state.lock:
                    state.clear_locked()
                    state.pdf_bytes = out_bytes
                    state.filename = new_name
                    state.source_path = None
                    state.dirty = True
                    state.last_proof = None
                    state.last_action_suffix = "images"
            self._send_json(200, {**info, "dirty": True})
            return

        if path == "/api/convert/office-to-pdf":
            max_office = 100 * 1024 * 1024
            ct = (self.headers.get("content-type") or "").lower()
            if "multipart/form-data" in ct:
                body = self._read_body_bounded(max_office + 2 * 1024 * 1024)
                parts = _parse_multipart(self.headers.get("content-type") or "", body)
                file_item = next(((fn, data) for nm, fn, data in parts if nm in {"file", "files"}), None)
                if file_item is None:
                    raise _ApiError(400, "Aucun document Office reçu.")
                raw_name, raw = file_item[0] or "document.docx", file_item[1]
            else:
                raw = self._read_body_bounded(max_office)
                raw_name = unquote(self.headers.get("x-pdfd-filename") or "document.docx")

            clean_stem = sanitize_filename(Path(raw_name).stem or raw_name, default="document")
            new_name = f"{clean_stem}.pdf"
            with state.mutation_lock:
                try:
                    out_bytes = _get_convert().office_to_pdf(raw, raw_name)
                except ValueError as exc:
                    raise _ApiError(400, str(exc)) from exc
                except (RuntimeError, OSError) as exc:
                    raise _ApiError(503, str(exc)) from exc
                except Exception as exc:
                    import subprocess

                    if isinstance(exc, subprocess.TimeoutExpired):
                        raise _ApiError(504, "Délai dépassé lors de la conversion LibreOffice.") from exc
                    raise

                if len(out_bytes) > MAX_PDF_BYTES:
                    raise _ApiError(413, "Le PDF converti dépasse 150 Mo.")
                if self.server.inspect_pdf_bytes(out_bytes):
                    raise _ApiError(400, "Le PDF converti est verrouillé.")
                info = self.server.get_doc_info(out_bytes, filename=new_name)
                with state.lock:
                    state.clear_locked()
                    state.pdf_bytes = out_bytes
                    state.filename = new_name
                    state.source_path = None
                    state.dirty = True
                    state.last_proof = None
                    state.last_action_suffix = "converti"
            self._send_json(200, {**info, "dirty": True})
            return

        if path == "/api/doc/save":
            req = self._read_json()
            mode = str(req.get("mode") or "default_folder")
            suffix_req = req.get("suffix")
            pdf_bytes, filename, source_path = _snapshot_loaded_pdf(state)
            stem = sanitize_filename(filename)
            with state.lock:
                tag = sanitize_filename(suffix_req or state.last_action_suffix or "traite", default="traite")

            saved = _save_bytes_non_overwriting(pdf_bytes, stem, tag, ".pdf", mode, source_path)
            if saved is None:
                self._send_json(200, {"canceled": True})
                return
            with state.lock:
                state.dirty = False
            self._send_json(200, {"saved_path": str(saved), "filename": saved.name, "bytes": len(pdf_bytes)})
            return

        raise _ApiError(404, "Route inconnue.")


def create_server(
    *,
    session_token: str,
    bound_port: int = 0,
    initial_pdf_path: Path | None = None,
    shutdown_callback: Callable[[], None] | None = None,
) -> PdfDreamerServer:
    return PdfDreamerServer(
        session_token=session_token,
        bound_port=bound_port,
        initial_pdf_path=initial_pdf_path,
        shutdown_callback=shutdown_callback,
    )
