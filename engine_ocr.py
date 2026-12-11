"""Zero-disk local Windows WinRT OCR helper for PDF Dreamer."""
from __future__ import annotations

import base64
import json
import os
import subprocess
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    import fitz

ALLOWED_OCR_LANGS = ("fr-FR", "en-US", "de-DE")

_PS_OCR_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$b64 = [Console]::In.ReadToEnd().Trim()
if ([string]::IsNullOrWhiteSpace($b64)) {
    Write-Output '{"text":"","lines":[]}'
    exit 0
}
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'
})[0]
function Await-WinRT($WinRtTask, $ResultType) {
    $netTask = $asTaskGeneric.MakeGenericMethod($ResultType).Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
}
[Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime] | Out-Null
[Windows.Storage.Streams.DataWriter, Windows.Storage.Streams, ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime] | Out-Null
[Windows.Graphics.Imaging.SoftwareBitmap, Windows.Graphics.Imaging, ContentType=WindowsRuntime] | Out-Null
[Windows.Media.Ocr.OcrEngine, Windows.Media.Ocr, ContentType=WindowsRuntime] | Out-Null
[Windows.Media.Ocr.OcrResult, Windows.Media.Ocr, ContentType=WindowsRuntime] | Out-Null
[Windows.Globalization.Language, Windows.Globalization, ContentType=WindowsRuntime] | Out-Null

$bytes = [Convert]::FromBase64String($b64)
$mem = [Windows.Storage.Streams.InMemoryRandomAccessStream]::new()
$writer = [Windows.Storage.Streams.DataWriter]::new($mem.GetOutputStreamAt(0))
$writer.WriteBytes($bytes)
$null = Await-WinRT ($writer.StoreAsync()) ([uint32])
$null = Await-WinRT ($writer.FlushAsync()) ([bool])
$writer.DetachStream() | Out-Null
$writer.Dispose()
$mem.Seek(0)

$decoder = Await-WinRT ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($mem)) ([Windows.Graphics.Imaging.BitmapDecoder])
$bitmap = Await-WinRT ($decoder.GetSoftwareBitmapAsync()) ([Windows.Graphics.Imaging.SoftwareBitmap])
$langTag = '__LANG_TAG__'
$langObj = [Windows.Globalization.Language]::new($langTag)
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromLanguage($langObj)
if ($null -eq $engine) {
    $engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
}
if ($null -eq $engine) {
    $mem.Dispose()
    Write-Output '{"text":"","lines":[]}'
    exit 0
}
$result = Await-WinRT ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
$mem.Dispose()

$linesOut = New-Object System.Collections.ArrayList
foreach ($ln in $result.Lines) {
    $wordsOut = New-Object System.Collections.ArrayList
    foreach ($wd in $ln.Words) {
        $null = $wordsOut.Add([ordered]@{
            text = $wd.Text
            x = [math]::Round($wd.BoundingRect.X, 2)
            y = [math]::Round($wd.BoundingRect.Y, 2)
            w = [math]::Round($wd.BoundingRect.Width, 2)
            h = [math]::Round($wd.BoundingRect.Height, 2)
        })
    }
    $null = $linesOut.Add([ordered]@{
        text = $ln.Text
        words = @($wordsOut)
    })
}
$payload = [ordered]@{
    text = $result.Text
    lines = @($linesOut)
}
Write-Output ($payload | ConvertTo-Json -Depth 6 -Compress)
"""


def validate_ocr_lang(lang: str) -> str:
    """Strictly validate OCR language tag against allowlist."""
    if lang not in ALLOWED_OCR_LANGS:
        raise ValueError(f"Langue OCR non autorisée : {lang}")
    return lang


def page_needs_ocr(page: fitz.Page) -> bool:
    """Return True when page looks like a scanned image without a usable text layer."""
    text_len = len(page.get_text("text").strip())
    return text_len < 15 and len(page.get_images()) > 0


def _normalize_lines(raw_lines: Any) -> list[dict[str, Any]]:
    if raw_lines is None:
        return []
    if isinstance(raw_lines, dict):
        raw_lines = [raw_lines]
    out: list[dict[str, Any]] = []
    for ln in raw_lines:
        if not isinstance(ln, dict):
            continue
        words = ln.get("words") or []
        if isinstance(words, dict):
            words = [words]
        clean_words = []
        for wd in words:
            if isinstance(wd, dict) and wd.get("text"):
                clean_words.append(
                    {
                        "text": str(wd["text"]),
                        "x": float(wd.get("x", 0.0)),
                        "y": float(wd.get("y", 0.0)),
                        "w": float(wd.get("w", 0.0)),
                        "h": float(wd.get("h", 0.0)),
                    }
                )
        out.append({"text": str(ln.get("text", "")), "words": clean_words})
    return out


def ocr_png_bytes(png_bytes: bytes, lang: str = "fr-FR") -> dict[str, Any]:
    """Run Windows WinRT OCR completely in memory via stdin/stdout (zero disk files)."""
    clean_lang = validate_ocr_lang(lang)
    if not png_bytes:
        return {"text": "", "lines": []}

    ps_code = _PS_OCR_SCRIPT.replace("__LANG_TAG__", clean_lang)
    b64_payload = base64.b64encode(png_bytes).decode("ascii")
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    ps_exe = os.path.join(sys_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(ps_exe):
        ps_exe = "powershell.exe"

    proc = subprocess.run(
        [
            ps_exe,
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            ps_code,
        ],
        input=b64_payload,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        timeout=35,
        creationflags=creationflags,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Échec OCR Windows ({proc.returncode}) : {proc.stderr.strip()}")

    lines_out = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines_out:
        return {"text": "", "lines": []}
    parsed = json.loads(lines_out[-1])
    return {
        "text": str(parsed.get("text", "")),
        "lines": _normalize_lines(parsed.get("lines")),
    }


def map_ocr_pixels_to_page_rect(
    raw: dict[str, Any],
    page_rect: tuple[float, float, float, float],
    pix_width: int,
    pix_height: int,
) -> dict[str, Any]:
    """Map pixel OCR word boxes onto PDF point coordinates given `page_rect=(x0,y0,x1,y1)`."""
    rx0, ry0, rx1, ry1 = [float(v) for v in page_rect]
    rw = max(rx1 - rx0, 1.0)
    rh = max(ry1 - ry0, 1.0)
    sx = rw / max(float(pix_width), 1.0)
    sy = rh / max(float(pix_height), 1.0)

    lines_pt: list[dict[str, Any]] = []
    for ln in raw.get("lines") or []:
        words_pt = []
        for wd in ln.get("words") or []:
            wx0 = rx0 + float(wd["x"]) * sx
            wy0 = ry0 + float(wd["y"]) * sy
            wx1 = rx0 + (float(wd["x"]) + float(wd["w"])) * sx
            wy1 = ry0 + (float(wd["y"]) + float(wd["h"])) * sy
            words_pt.append({"text": wd["text"], "rect": [wx0, wy0, wx1, wy1]})
        lines_pt.append({"text": ln["text"], "words": words_pt})

    return {"text": str(raw.get("text") or ""), "lines": lines_pt}


def ocr_page(page: fitz.Page, lang: str = "fr-FR", dpi: int = 200) -> dict[str, Any]:
    """Render page to RGB PNG in RAM, run WinRT OCR, and map boxes to PDF points."""
    import fitz

    pix = page.get_pixmap(dpi=dpi, colorspace=fitz.csRGB, alpha=False)
    png_bytes = pix.tobytes("png")
    raw = ocr_png_bytes(png_bytes, lang=lang)
    pr = page.rect
    return map_ocr_pixels_to_page_rect(
        raw,
        (float(pr.x0), float(pr.y0), float(pr.x1), float(pr.y1)),
        int(pix.width),
        int(pix.height),
    )


def map_line_span_to_rects(
    line_words: list[dict[str, Any]],
    line_text: str,
    start: int,
    end: int,
    pad_pt: float = 2.0,
) -> list[tuple[float, float, float, float]]:
    """Map character span [start, end) in `line_text` onto PDF point bounding rects."""
    if not line_words or end <= start:
        return []

    spans: list[tuple[int, int, list[float]]] = []
    cursor = 0
    for wd in line_words:
        wtxt = wd["text"]
        pos = line_text.find(wtxt, cursor)
        if pos < 0:
            # Fallback if WinRT line spacing changed slightly
            pos = cursor
        w_end = pos + len(wtxt)
        spans.append((pos, w_end, wd["rect"]))
        cursor = w_end

    matched_rects = [
        rect for (ws, we, rect) in spans if we > start and ws < end
    ]
    if not matched_rects:
        return []

    x0 = min(r[0] for r in matched_rects) - pad_pt
    y0 = min(r[1] for r in matched_rects) - pad_pt
    x1 = max(r[2] for r in matched_rects) + pad_pt
    y1 = max(r[3] for r in matched_rects) + pad_pt
    return [(x0, y0, x1, y1)]
