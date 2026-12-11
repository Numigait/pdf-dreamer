# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.1.x   | Yes       |

## Reporting a Vulnerability

If you discover a security vulnerability in PDF Dreamer (such as an AppContainer sandbox escape, IPC path traversal / Zip Slip, CSRF/DNS-rebinding bypass, or redaction residue leak), please report it responsibly through GitHub Security Advisories for this repository rather than opening a public issue.

## Threat Model & Security Controls

### Enforced Guarantees

- **Zero-capability Windows AppContainer (`sandbox_win.py`)**: PyMuPDF (`fitz`) runs exclusively in `sandbox_worker.py` inside `PDFDreamer.ParserSandbox` with zero network capabilities, minimal environment variables, a `1 GiB` / `1`-process / `UILIMIT_ALL` Job Object, and read-only `(RX)` ACLs on the Python runtime and worker scripts. Failure to initialize the sandbox fails closed (`HTTP 503`/`504`) with no host-side fallback.
- **Parent-side IPC output confinement (`app.py`)**: every filename returned by the untrusted AppContainer worker during `/api/pages/split` or `/api/convert/pdf-to-images` is re-sanitized to a plain basename with allowlisted extensions (`.pdf`, `.png`, `.jpg`), verified against path traversal/colons/control characters/Windows reserved device names, and strictly resolved inside the target output subfolder (`_resolve_confined_child`) before exclusive creation (`"xb"`). `_pack_zip` also rejects unsafe entry names fail-closed. OCR batches returned by the worker are strictly bounded to the requested page indices (`<= 200` pages) and validated as strict PNG IHDR payloads (`<= 25 MiB`, `<= 40 Mpixels`) before host-side WinRT decoding.
- **Local HTTP hardening (`security.py`)**: bound exclusively to `127.0.0.1:<ephemeral_port>`, strict `Host` validation (anti-DNS-rebinding), `Origin`/`Referer` CSRF enforcement, per-session CSPRNG token (`HttpOnly; SameSite=Strict`), strict CSP (`default-src 'self'`), `Cache-Control: no-store`, and generic `HTTP 500` error responses that never echo host paths or tracebacks.
- **Native launcher & HKCU-only registration**: `launcher_src/PDFDreamer.cs` rejects UNC paths, URIs, NTFS alternate data streams, control characters, and symlinks/reparse points. `inscrire_windows.py` writes only under `HKCU` and never touches `HKLM` or `UserChoice`.
- **Qualified Windows system executables**: `icacls.exe`, `taskkill.exe`, and `powershell.exe` are resolved explicitly under `%SystemRoot%\System32`.

### Known Limitations (Explicitly Outside AppContainer)

1. **Optional Office → PDF (`engine_convert.py`)**: launches local LibreOffice (`soffice --headless`) outside AppContainer using temporary files in `%TEMP%` cleaned in `finally`. Untrusted Office documents with external links or macros should not be converted with this feature.
2. **Optional WinRT OCR (`engine_ocr.py`)**: runs Windows WinRT OCR via `System32\WindowsPowerShell\v1.0\powershell.exe` on the host in memory (no image written to disk, capped at `200` pages), decoding PNG blobs returned by the worker.
3. **Same-user local process threat**: the dedicated Edge/Chrome window receives the session bootstrap token via `--app=http://127.0.0.1:<port>/?token=...`, which is visible to other processes running under the same Windows user account while the window is open.
4. **Destructive redaction limits**: outside hardened raster mode, complex partial vector curves may require visual inspection; always verify sensitive documents using hardened mode when in doubt.
