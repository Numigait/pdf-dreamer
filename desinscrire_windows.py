"""Cleanly unregister PDF Dreamer from HKCU and remove AppContainer sandbox ACLs/profile."""
from __future__ import annotations

import ctypes
from pathlib import Path
import sys
import winreg

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from sandbox_win import remove_appcontainer_sandbox

PROG_ID = "PDFDreamer.Document"
APP_KEY_NAME = "PDFDreamer.exe"
REG_APP_NAME = "PDFDreamer"
_SHCNE_ASSOCCHANGED = 0x08000000
_SHCNF_IDLIST = 0x0000


def _delete_hkcu_tree(subkey: str) -> None:
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ | winreg.KEY_WRITE
        ) as key:
            while True:
                try:
                    child = winreg.EnumKey(key, 0)
                except OSError:
                    break
                _delete_hkcu_tree(rf"{subkey}\{child}")
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, subkey)
    except FileNotFoundError:
        return


def _delete_hkcu_value(subkey: str, value_name: str) -> None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE) as key:
            winreg.DeleteValue(key, value_name)
    except FileNotFoundError:
        return


def unregister_pdf_dreamer(base_dir: Path = BASE_DIR) -> bool:
    """Remove only PDF Dreamer HKCU entries and AppContainer sandbox ACLs (never UserChoice)."""
    _delete_hkcu_value(r"Software\Classes\.pdf\OpenWithProgids", PROG_ID)
    _delete_hkcu_value(r"Software\RegisteredApplications", REG_APP_NAME)
    _delete_hkcu_tree(rf"Software\Classes\{PROG_ID}")
    _delete_hkcu_tree(rf"Software\Classes\Applications\{APP_KEY_NAME}")
    _delete_hkcu_tree(r"Software\PDFDreamer")

    removed_sandbox = remove_appcontainer_sandbox(Path(base_dir).resolve())
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.SHChangeNotify.argtypes = [ctypes.c_long, ctypes.c_uint, ctypes.c_void_p, ctypes.c_void_p]
    shell32.SHChangeNotify.restype = None
    shell32.SHChangeNotify(_SHCNE_ASSOCCHANGED, _SHCNF_IDLIST, None, None)
    return removed_sandbox


def main() -> None:
    removed = unregister_pdf_dreamer(BASE_DIR)
    print(f"Désinscription HKCU terminée (profil AppContainer supprimé={removed}).")


if __name__ == "__main__":
    main()
