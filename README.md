# PDF Dreamer

Local Windows PDF editor and destructive redaction tool isolating PDF/image parsing inside a **Windows AppContainer kernel sandbox** (zero network capabilities, read-only minimal ACLs, `1 GiB` Job Object).

*Outil PDF local pour Windows : caviardage destructif avec preuve zéro résidu, édition de pages, annotations, chiffrement AES-256 et isolation noyau Windows AppContainer.*

---

## Key Capabilities

- **Destructive redaction with zero-residue proof**: text search, pattern detection (`IBAN` mod 97, email, French phone, NIR, SIRET/card Luhn), optional local Windows WinRT OCR, hardened raster flattening (up to `220 DPI`, `40 Mpixels` cap), metadata/XMP/bookmark/JS/attachment scrub, and post-redaction verification.
- **AppContainer PDF/image parser sandbox**: `PyMuPDF` (`fitz`) never imports in the parent HTTP process (`app.py`). All PDF/image parsing runs inside `sandbox_worker.py` under a 0-capability Windows AppContainer (`PDFDreamer.ParserSandbox`) with parent-side strict filename sanitization and directory confinement on every output.
- **Original-safe saving**: never overwrites source files or existing outputs (`O_EXCL` / `"xb"` exclusive creation or Windows Save As dialog).
- **Page management & conversions**: reorder, rotate, delete, extract, split (folder or ZIP), merge, AcroForm fill + `doc.bake` flatten, compression, AES-256 encryption, PDF ↔ images, PDF → text, and optional Office → PDF via local headless LibreOffice.
- **Local-only UI**: `100%` Python stdlib HTTP server bound to `127.0.0.1:<ephemeral_port>`, strict CSP (`default-src 'self'`), `HttpOnly; SameSite=Strict` session cookie, `Host`/`Origin`/`Referer` checks, zero CDN or telemetry.

---

## Requirements & Quick Start (Windows 10/11)

- **OS**: Windows 10 or Windows 11 (AppContainer + optional WinRT OCR).
- **Python**: Python `3.10+` (`python.exe` / `pythonw.exe`).
- **Runtime dependency**: `PyMuPDF>=1.24.0` (licensed under `AGPL-3.0` or Artifex commercial license).
- **Optional**: Microsoft Edge or Google Chrome (dedicated `--app` window), LibreOffice (`soffice` for Office → PDF), `Pillow>=10.0.0` (test suite only).

```powershell
# 1. Install runtime dependency
python -m pip install -r requirements.txt

# 2. Launch directly
pythonw.exe -S -B lancer_pdf_dreamer.pyw
```

### Build the Native Windows Launcher (`PDFDreamer.exe`)

```powershell
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe `
  /nologo /target:winexe /optimize+ `
  /win32icon:pdf_dreamer.ico `
  /out:PDFDreamer.exe `
  launcher_src\PDFDreamer.cs
```

### Optional Windows "Open With" Registration (`HKCU` Only)

```powershell
python -B inscrire_windows.py      # Registers under HKCU only (never touches HKLM or UserChoice)
python -B desinscrire_windows.py   # Cleanly removes HKCU keys and AppContainer profile
```

### Run Automated Tests

```powershell
python -m pip install Pillow
python -B -m unittest discover -s tests -v
```

---

## Honest Security Boundaries

See [SECURITY.md](SECURITY.md) and [SPECS.md](SPECS.md) for the full threat model:

- **Inside AppContainer (0 network, 1 GiB limit)**: all PyMuPDF parsing, rendering, redaction, merging, splitting, compression, encryption, and image-to-PDF conversion.
- **Outside AppContainer (explicitly documented)**:
  - **Office → PDF**: invokes local headless LibreOffice (`soffice`) on the host using a temporary directory in `%TEMP%` wiped in `finally`. Do not convert untrusted Office documents containing external links or macros.
  - **Optional WinRT OCR**: invokes Windows PowerShell (`%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe`) in memory (`stdin`/`stdout`, zero image files written to disk, capped at `200` pages), decoding sandbox-rendered PNG bytes on the host.

---

## License & Third-Party Notices

- **License**: GNU Affero General Public License v3.0 (`AGPL-3.0`) — see [LICENSE](LICENSE). This project depends on [PyMuPDF](https://github.com/pymupdf/PyMuPDF), which is dual-licensed under `AGPL-3.0` or a commercial license from Artifex Software.
- **Icons**: All bundled icons (`pdf_dreamer.ico`, `static/icon_*.png`, `static/pdf_dreamer_icon.png`) were created locally from original vector artwork for this project (`© Numigait`, licensed under `AGPL-3.0`).
- **Non-affiliation**: Windows, Microsoft Edge, Google Chrome, LibreOffice, Adobe XMP, and PyMuPDF/MuPDF are trademarks of their respective owners; this project is independent and not affiliated with any of them.
