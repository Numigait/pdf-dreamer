"""Security, isolation, anti-overwrite, and native Save dialog helpers for PDF Dreamer (100% stdlib)."""
from __future__ import annotations

import hmac
import json
import re
import secrets
import sys
from pathlib import Path
from typing import Iterable, Mapping

def _resolve_default_output_dir() -> Path | None:
    try:
        return Path.home() / "Desktop" / "PDF Dreamer"
    except RuntimeError:
        return None


DEFAULT_OUTPUT_DIR: Path | None = _resolve_default_output_dir()
MAX_PDF_BYTES = 150 * 1024 * 1024  # 150 MB safety limit

CSP_POLICY = (
    "default-src 'self'; "
    "img-src 'self' blob: data:; "
    "style-src 'self'; "
    "script-src 'self'; "
    "connect-src 'self'; "
    "frame-ancestors 'none'; "
    "base-uri 'none'; "
    "form-action 'self'"
)

_INVALID_WIN_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_MUTATING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
_SESSION_COOKIE_NAME = "pdfd_session"


def generate_session_token() -> str:
    """Return a high-entropy URL-safe session token."""
    return secrets.token_urlsafe(32)


def ensure_default_output_dir() -> Path:
    """Create and return Desktop\\PDF Dreamer output folder."""
    target = DEFAULT_OUTPUT_DIR or (Path.home() / "Desktop" / "PDF Dreamer")
    target.mkdir(parents=True, exist_ok=True)
    return target


def sanitize_filename(name: str, default: str = "document") -> str:
    """Strip paths, traversal patterns, and invalid Windows filename chars."""
    raw = str(name or "").replace("\x00", "")
    raw = raw.replace("\\", "/").split("/")[-1]
    stem = re.sub(r"\.(pdf|zip)$", "", raw, flags=re.IGNORECASE)
    stem = _INVALID_WIN_CHARS_RE.sub("_", stem)
    stem = stem.replace("..", "_").strip(" .")[:120].strip(" .")
    if not stem:
        stem = default
    parts = stem.split(".", 1)
    first_comp = parts[0].rstrip(" ").upper()
    if first_comp in {
        "CON", "PRN", "AUX", "NUL",
        "COM\u00b9", "COM\u00b2", "COM\u00b3",
        "LPT\u00b9", "LPT\u00b2", "LPT\u00b3",
        *(f"COM{i}" for i in range(1, 10)),
        *(f"LPT{i}" for i in range(1, 10)),
    }:
        if len(parts) == 2:
            stem = f"{parts[0].rstrip(' ')}_doc.{parts[1]}"
        else:
            stem = f"{stem}_doc"
    return stem


def _resolve_safe(p: Path) -> Path:
    try:
        return p.resolve(strict=False)
    except Exception:
        return p.absolute()


def unique_non_overwriting_path(
    directory: Path,
    stem: str,
    suffix_tag: str = "",
    ext: str = ".pdf",
    forbidden_paths: Iterable[Path] | None = None,
) -> Path:
    """Return a path inside `directory` guaranteed not to exist or collide with `forbidden_paths`."""
    directory.mkdir(parents=True, exist_ok=True)
    clean_stem = sanitize_filename(stem)
    clean_tag = sanitize_filename(suffix_tag, default="") if suffix_tag else ""
    clean_ext = ext if ext.startswith(".") else f".{ext}"

    forbidden_resolved = {_resolve_safe(p) for p in (forbidden_paths or []) if p is not None}

    base_name = f"{clean_stem}_{clean_tag}" if clean_tag else clean_stem
    candidate = directory / f"{base_name}{clean_ext}"
    counter = 2
    while candidate.exists() or _resolve_safe(candidate) in forbidden_resolved:
        candidate = directory / f"{base_name}_{counter}{clean_ext}"
        counter += 1
        if counter > 10000:
            raise RuntimeError("Impossible de trouver un nom de fichier libre sans écrasement.")
    return candidate


def unique_subfolder(directory: Path, base_name: str) -> Path:
    """Create and return a fresh subfolder inside `directory` without overwriting."""
    directory.mkdir(parents=True, exist_ok=True)
    clean = sanitize_filename(base_name, default="decoupe")
    candidate = directory / clean
    counter = 2
    while candidate.exists():
        candidate = directory / f"{clean}_{counter}"
        counter += 1
        if counter > 10000:
            raise RuntimeError("Impossible de créer un sous-dossier libre.")
    candidate.mkdir(parents=True, exist_ok=False)
    return candidate


def is_forbidden_overwrite(target: Path, source_path: Path | None) -> bool:
    """Return True if `target` already exists or matches the currently open source file."""
    if target.exists():
        return True
    if source_path is not None and _resolve_safe(target) == _resolve_safe(source_path):
        return True
    return False


def pick_save_path_windows(
    initial_dir: Path,
    initial_filename: str,
    filetypes: list[tuple[str, str]] | None = None,
    default_ext: str = ".pdf",
) -> Path | None:
    """Open native Windows Save As dialog in an isolated short-lived subprocess."""
    import subprocess

    ensure_default_output_dir()
    payload = {
        "initialdir": str(initial_dir),
        "initialfile": initial_filename,
        "defaultextension": default_ext,
        "filetypes": filetypes or [("Documents PDF", "*.pdf")],
        "title": "Enregistrer sous — PDF Dreamer",
    }
    script = (
        "import json, sys, tkinter as tk; "
        "from tkinter import filedialog; "
        "cfg = json.load(sys.stdin); "
        "root = tk.Tk(); root.withdraw(); root.attributes('-topmost', True); "
        "p = filedialog.asksaveasfilename("
        "parent=root, title=cfg['title'], initialdir=cfg['initialdir'], "
        "initialfile=cfg['initialfile'], defaultextension=cfg['defaultextension'], "
        "filetypes=[tuple(x) for x in cfg['filetypes']]); "
        "root.destroy(); "
        "print(json.dumps({'path': p or ''}))"
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [sys.executable, "-B", "-c", script],
            input=json.dumps(payload),
            text=True,
            capture_output=True,
            timeout=300,
            creationflags=creationflags,
        )
    except (subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0:
        return None
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        return None
    try:
        data = json.loads(lines[-1])
    except json.JSONDecodeError:
        return None
    chosen = data.get("path") or ""
    return Path(chosen) if chosen else None


def security_headers() -> dict[str, str]:
    """Return strict local security & no-cache HTTP headers."""
    return {
        "Content-Security-Policy": CSP_POLICY,
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "same-origin",
        "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
        "Pragma": "no-cache",
        "Expires": "0",
    }


def session_cookie_header(session_token: str) -> str:
    """Return Set-Cookie header value for the HttpOnly Strict session cookie."""
    return f"{_SESSION_COOKIE_NAME}={session_token}; HttpOnly; SameSite=Strict; Path=/"


def parse_cookies(cookie_header: str | None) -> dict[str, str]:
    """Parse HTTP Cookie header safely without throwing on malformed unrelated tokens."""
    out: dict[str, str] = {}
    if not cookie_header:
        return out
    for part in cookie_header.split(";"):
        item = part.strip()
        if "=" not in item:
            continue
        k, v = item.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def check_http_security(
    method: str,
    path: str,
    query_params: Mapping[str, list[str]],
    headers: Mapping[str, str],
    session_token: str,
    bound_port: int,
) -> tuple[int | None, str | None, bool]:
    """Enforce Host, Origin/Referer, session token, and cookie rules.

    Returns (error_status, error_detail, should_set_cookie).
    """
    allowed_hosts = {f"127.0.0.1:{bound_port}", f"localhost:{bound_port}"}
    allowed_origins = {f"http://127.0.0.1:{bound_port}", f"http://localhost:{bound_port}"}

    # Case-insensitive header lookup
    hdr_low = {k.lower(): v for k, v in headers.items()}

    host = (hdr_low.get("host") or "").lower()
    if host not in allowed_hosts:
        return 403, "Hôte non autorisé.", False

    origin = hdr_low.get("origin")
    if origin is not None and origin.lower() not in allowed_origins:
        return 403, "Origine ou référent refusé.", False

    if method.upper() in _MUTATING_METHODS:
        referer = hdr_low.get("referer")
        if referer is not None:
            ref_low = referer.lower()
            if not any(
                ref_low == orig or ref_low.startswith(orig + "/")
                for orig in allowed_origins
            ):
                return 403, "Origine ou référent refusé.", False

    if path in {"/api/ping", "/favicon.ico"}:
        return None, None, False

    cookies = parse_cookies(hdr_low.get("cookie"))
    c_token = cookies.get(_SESSION_COOKIE_NAME)
    c_ok = bool(c_token and hmac.compare_digest(c_token, session_token))

    if path == "/":
        q_token = (query_params.get("token") or [None])[0]
        q_ok = bool(q_token and hmac.compare_digest(q_token, session_token))
        if not (q_ok or c_ok):
            return 403, "Jeton de session requis.", False
        return None, None, q_ok

    if path.startswith("/api/"):
        h_token = hdr_low.get("x-pdfd-token")
        h_ok = bool(h_token and hmac.compare_digest(h_token, session_token))
        if not (h_ok or c_ok):
            return 401, "Authentification session invalide.", False
        return None, None, False

    if path.startswith("/static/"):
        ref_low = (hdr_low.get("referer") or "").lower()
        ref_ok = any(
            ref_low == orig or ref_low.startswith(orig + "/")
            for orig in allowed_origins
        )
        if not (c_ok or ref_ok):
            return 403, "Accès statique hors session refusé.", False
        return None, None, False

    return None, None, False
