"""Reversible per-user (HKCU only) Windows .pdf registration and AppContainer setup for PDF Dreamer."""
from __future__ import annotations

import ctypes
from pathlib import Path
import sys
import winreg

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from sandbox_win import ensure_appcontainer_ready

PROG_ID = "PDFDreamer.Document"
APP_KEY_NAME = "PDFDreamer.exe"
REG_APP_NAME = "PDFDreamer"
CAPABILITIES_PATH = r"Software\PDFDreamer\Capabilities"
_SHCNE_ASSOCCHANGED = 0x08000000
_SHCNF_IDLIST = 0x0000


def _set_reg_sz(subkey: str, value_name: str, data: str) -> None:
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as key:
        winreg.SetValueEx(key, value_name, 0, winreg.REG_SZ, data)


def register_pdf_dreamer(base_dir: Path = BASE_DIR) -> dict[str, str]:
    """Ensure AppContainer ACLs and register PDF Dreamer under HKCU (never modifying UserChoice)."""
    base = Path(base_dir).resolve()
    exe_path = base / "PDFDreamer.exe"
    ico_path = base / "pdf_dreamer.ico"
    if not exe_path.is_file():
        raise FileNotFoundError(f"Lanceur natif introuvable : {exe_path}")
    if not ico_path.is_file():
        raise FileNotFoundError(f"Icône introuvable : {ico_path}")

    sid_str = ensure_appcontainer_ready(base, force_acl=True)
    cmd_val = f'"{exe_path}" "%1"'
    icon_val = f"{ico_path},0"

    # 1. ProgID PDFDreamer.Document
    _set_reg_sz(rf"Software\Classes\{PROG_ID}", "", "Document PDF Dreamer")
    _set_reg_sz(rf"Software\Classes\{PROG_ID}", "FriendlyTypeName", "Document PDF Dreamer")
    _set_reg_sz(rf"Software\Classes\{PROG_ID}\DefaultIcon", "", icon_val)
    _set_reg_sz(rf"Software\Classes\{PROG_ID}\shell\open", "FriendlyAppName", "PDF Dreamer")
    _set_reg_sz(rf"Software\Classes\{PROG_ID}\shell\open\command", "", cmd_val)

    # 2. Applications\PDFDreamer.exe for Windows "Ouvrir avec"
    app_root = rf"Software\Classes\Applications\{APP_KEY_NAME}"
    _set_reg_sz(app_root, "FriendlyAppName", "PDF Dreamer")
    _set_reg_sz(app_root, "ApplicationCompany", "PDF Dreamer")
    _set_reg_sz(rf"{app_root}\DefaultIcon", "", icon_val)
    _set_reg_sz(rf"{app_root}\SupportedTypes", ".pdf", "")
    _set_reg_sz(rf"{app_root}\shell\open", "FriendlyAppName", "PDF Dreamer")
    _set_reg_sz(rf"{app_root}\shell\open\command", "", cmd_val)

    # 3. .pdf\OpenWithProgids
    _set_reg_sz(r"Software\Classes\.pdf\OpenWithProgids", PROG_ID, "")

    # 4. Capabilities & RegisteredApplications (visible in Windows "Applications par défaut")
    _set_reg_sz(CAPABILITIES_PATH, "ApplicationName", "PDF Dreamer")
    _set_reg_sz(
        CAPABILITIES_PATH,
        "ApplicationDescription",
        "Lecteur et éditeur PDF local isolé dans une sandbox AppContainer sans accès réseau.",
    )
    _set_reg_sz(rf"{CAPABILITIES_PATH}\FileAssociations", ".pdf", PROG_ID)
    _set_reg_sz(r"Software\RegisteredApplications", REG_APP_NAME, CAPABILITIES_PATH)

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    shell32.SHChangeNotify.restype = None
    shell32.SHChangeNotify(_SHCNE_ASSOCCHANGED, _SHCNF_IDLIST, None, None)
    return {
        "sid": sid_str,
        "exe": str(exe_path),
        "icon": str(ico_path),
        "prog_id": PROG_ID,
    }


def main() -> None:
    info = register_pdf_dreamer(BASE_DIR)
    print(f"Inscription HKCU réussie : ProgID={info['prog_id']} SID={info['sid']}")


if __name__ == "__main__":
    main()
