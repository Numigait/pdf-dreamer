@echo off
setlocal
if exist "%~dp0PDFDreamer.exe" (
    if "%~1"=="" (
        start "" "%~dp0PDFDreamer.exe"
    ) else (
        start "" "%~dp0PDFDreamer.exe" "%~1"
    )
    exit /b 0
)
if "%~1"=="" (
    start "" pythonw.exe -S -B "%~dp0lancer_pdf_dreamer.pyw"
) else (
    start "" pythonw.exe -S -B "%~dp0lancer_pdf_dreamer.pyw" "%~1"
)
