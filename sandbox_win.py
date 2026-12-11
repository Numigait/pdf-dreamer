"""Windows AppContainer kernel sandbox + Job Object process bridge for PDF Dreamer."""
from __future__ import annotations

from collections import deque
import ctypes
from ctypes import wintypes
import json
import msvcrt
import os
from pathlib import Path
import site
import struct
import subprocess
import sys
import threading
from typing import Any, BinaryIO

APPCONTAINER_NAME = "PDFDreamer.ParserSandbox"
APPCONTAINER_DISPLAY = "PDF Dreamer Isolated PDF Parser"
APPCONTAINER_DESC = "Sandbox sans reseau ni acces disque pour lecture PDF PyMuPDF"

WORKER_MEMORY_LIMIT = 1024 * 1024 * 1024  # 1 GiB
WORKER_CALL_TIMEOUT = 60.0
WORKER_HANDSHAKE_TIMEOUT = 20.0
MAX_META_BYTES = 16 * 1024 * 1024
MAX_FRAME_BLOBS = 1024
MAX_FRAME_TOTAL_BYTES = 220 * 1024 * 1024

# Strict allowlist: ONLY worker modules receive (RX); NEVER .browser_shell, static/, tests/, app.py, or user personal folders
_WORKER_READONLY_FILES = (
    "sandbox_worker.py",
    "engine_pages.py",
    "engine_redact.py",
    "engine_annotate.py",
    "engine_optimize.py",
    "engine_convert.py",
    "engine_ocr.py",
    "security.py",
)

# Win32 constants
_HANDLE_FLAG_INHERIT = 0x00000001
_STARTF_USESTDHANDLES = 0x00000100
_CREATE_SUSPENDED = 0x00000004
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_CREATE_NO_WINDOW = 0x08000000
_EXTENDED_STARTUPINFO_PRESENT = 0x00080000

_PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
_PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES = 0x00020009

_JobObjectBasicUIRestrictions = 4
_JobObjectExtendedLimitInformation = 9

_JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
_JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
_JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x00000400
_JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
_JOB_OBJECT_UILIMIT_ALL = 0x000000FF

_HRESULT_ALREADY_EXISTS = 0x800700B7

_SE_FILE_OBJECT = 1
_DACL_SECURITY_INFORMATION = 0x00000004
_SET_ACCESS = 2
_REVOKE_ACCESS = 4
_NO_INHERITANCE = 0
_TRUSTEE_IS_SID = 0
_TRUSTEE_IS_UNKNOWN = 5
_FILE_GENERIC_READ_EXEC = 0x001200A9
_SECURITY_DESCRIPTOR_REVISION = 1
_ACL_SIZE_INFORMATION_CLASS = 2
_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_DENIED_ACE_TYPE = 1
_INHERIT_ONLY_ACE = 0x08
_FILE_READ_DATA = 0x00000001
_FILE_EXECUTE = 0x00000020
_GENERIC_READ = 0x80000000
_GENERIC_EXECUTE = 0x20000000
_GENERIC_ALL = 0x10000000
_ALL_APP_PACKAGES_SID = "S-1-15-2-1"


class ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", wintypes.DWORD),
        ("AclBytesInUse", wintypes.DWORD),
        ("AclBytesFree", wintypes.DWORD),
    ]


class ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_ubyte),
        ("AceFlags", ctypes.c_ubyte),
        ("AceSize", wintypes.WORD),
    ]


class ACCESS_ACE(ctypes.Structure):
    _fields_ = [
        ("Header", ACE_HEADER),
        ("Mask", wintypes.DWORD),
        ("SidStart", wintypes.DWORD),
    ]


class SandboxError(RuntimeError):
    """Raised when Windows AppContainer sandbox initialization or execution fails."""


class SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", wintypes.DWORD),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", wintypes.BOOL),
    ]


class SECURITY_CAPABILITIES(ctypes.Structure):
    _fields_ = [
        ("AppContainerSid", ctypes.c_void_p),
        ("Capabilities", ctypes.c_void_p),
        ("CapabilityCount", wintypes.DWORD),
        ("Reserved", wintypes.DWORD),
    ]


class STARTUPINFOW(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("lpReserved", wintypes.LPWSTR),
        ("lpDesktop", wintypes.LPWSTR),
        ("lpTitle", wintypes.LPWSTR),
        ("dwX", wintypes.DWORD),
        ("dwY", wintypes.DWORD),
        ("dwXSize", wintypes.DWORD),
        ("dwYSize", wintypes.DWORD),
        ("dwXCountChars", wintypes.DWORD),
        ("dwYCountChars", wintypes.DWORD),
        ("dwFillAttribute", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("wShowWindow", wintypes.WORD),
        ("cbReserved2", wintypes.WORD),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", wintypes.HANDLE),
        ("hStdOutput", wintypes.HANDLE),
        ("hStdError", wintypes.HANDLE),
    ]


class STARTUPINFOEXW(ctypes.Structure):
    _fields_ = [
        ("StartupInfo", STARTUPINFOW),
        ("lpAttributeList", ctypes.c_void_p),
    ]


class PROCESS_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("hProcess", wintypes.HANDLE),
        ("hThread", wintypes.HANDLE),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class JOBOBJECT_BASIC_UI_RESTRICTIONS(ctypes.Structure):
    _fields_ = [("UIRestrictionsClass", wintypes.DWORD)]


class TRUSTEE_W(ctypes.Structure):
    _fields_ = [
        ("pMultipleTrustee", ctypes.c_void_p),
        ("MultipleTrusteeOperation", ctypes.c_int),
        ("TrusteeForm", ctypes.c_int),
        ("TrusteeType", ctypes.c_int),
        ("ptstrName", ctypes.c_void_p),
    ]


class EXPLICIT_ACCESS_W(ctypes.Structure):
    _fields_ = [
        ("grfAccessPermissions", wintypes.DWORD),
        ("grfAccessMode", ctypes.c_int),
        ("grfInheritance", wintypes.DWORD),
        ("Trustee", TRUSTEE_W),
    ]


_WIN32_CACHE = None


def _win32():
    global _WIN32_CACHE
    if _WIN32_CACHE is not None:
        return _WIN32_CACHE

    if os.name != "nt":
        raise SandboxError("AppContainer Windows requis.")

    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.CreateAppContainerProfile.restype = ctypes.c_int32

    userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_int32

    userenv.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
    userenv.DeleteAppContainerProfile.restype = ctypes.c_int32

    advapi32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL

    advapi32.FreeSid.argtypes = [ctypes.c_void_p]
    advapi32.FreeSid.restype = ctypes.c_void_p

    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.c_int,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD

    advapi32.SetEntriesInAclW.argtypes = [
        wintypes.ULONG,
        ctypes.POINTER(EXPLICIT_ACCESS_W),
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.SetEntriesInAclW.restype = wintypes.DWORD

    advapi32.InitializeSecurityDescriptor.argtypes = [ctypes.c_void_p, wintypes.DWORD]
    advapi32.InitializeSecurityDescriptor.restype = wintypes.BOOL

    advapi32.SetSecurityDescriptorDacl.argtypes = [
        ctypes.c_void_p,
        wintypes.BOOL,
        ctypes.c_void_p,
        wintypes.BOOL,
    ]
    advapi32.SetSecurityDescriptorDacl.restype = wintypes.BOOL

    advapi32.SetFileSecurityW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_void_p,
    ]
    advapi32.SetFileSecurityW.restype = wintypes.BOOL

    advapi32.ConvertStringSidToSidW.argtypes = [
        wintypes.LPCWSTR,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.ConvertStringSidToSidW.restype = wintypes.BOOL

    advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
    ]
    advapi32.GetAclInformation.restype = wintypes.BOOL

    advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetAce.restype = wintypes.BOOL

    advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi32.EqualSid.restype = wintypes.BOOL

    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(wintypes.HANDLE),
        ctypes.POINTER(SECURITY_ATTRIBUTES),
        wintypes.DWORD,
    ]
    kernel32.CreatePipe.restype = wintypes.BOOL

    kernel32.SetHandleInformation.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD]
    kernel32.SetHandleInformation.restype = wintypes.BOOL

    kernel32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    kernel32.InitializeProcThreadAttributeList.restype = wintypes.BOOL

    kernel32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.UpdateProcThreadAttribute.restype = wintypes.BOOL

    kernel32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    kernel32.DeleteProcThreadAttributeList.restype = None

    kernel32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.c_void_p,
        ctypes.POINTER(PROCESS_INFORMATION),
    ]
    kernel32.CreateProcessW.restype = wintypes.BOOL

    kernel32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    kernel32.CreateJobObjectW.restype = wintypes.HANDLE

    kernel32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    kernel32.SetInformationJobObject.restype = wintypes.BOOL

    kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    kernel32.AssignProcessToJobObject.restype = wintypes.BOOL

    kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
    kernel32.ResumeThread.restype = wintypes.DWORD

    kernel32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    kernel32.TerminateProcess.restype = wintypes.BOOL

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD

    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL

    _WIN32_CACHE = (userenv, advapi32, kernel32)
    return _WIN32_CACHE


def _sid_to_string(psid: ctypes.c_void_p) -> str:
    _, advapi32, kernel32 = _win32()
    str_ptr = ctypes.c_void_p()
    if not advapi32.ConvertSidToStringSidW(psid, ctypes.byref(str_ptr)):
        raise SandboxError(f"ConvertSidToStringSidW failed ({ctypes.get_last_error()})")
    try:
        return str(ctypes.wstring_at(str_ptr.value))
    finally:
        kernel32.LocalFree(str_ptr)


def _get_or_create_appcontainer_sid(create_if_missing: bool = True) -> tuple[ctypes.c_void_p, str, bool]:
    """Return `(psid, sid_str, newly_created)`. Caller must free `psid` with `advapi32.FreeSid`."""
    userenv, advapi32, _ = _win32()
    psid = ctypes.c_void_p()
    created = False

    if create_if_missing:
        hr = userenv.CreateAppContainerProfile(
            APPCONTAINER_NAME,
            APPCONTAINER_DISPLAY,
            APPCONTAINER_DESC,
            None,
            0,
            ctypes.byref(psid),
        )
        hr_u32 = hr & 0xFFFFFFFF
        if hr == 0:
            created = True
        elif hr_u32 == _HRESULT_ALREADY_EXISTS:
            psid = ctypes.c_void_p()
            hr2 = userenv.DeriveAppContainerSidFromAppContainerName(APPCONTAINER_NAME, ctypes.byref(psid))
            if hr2 < 0 or not psid.value:
                raise SandboxError(f"DeriveAppContainerSid failed (0x{hr2 & 0xFFFFFFFF:08X})")
        else:
            raise SandboxError(f"CreateAppContainerProfile failed (0x{hr_u32:08X})")
    else:
        hr = userenv.DeriveAppContainerSidFromAppContainerName(APPCONTAINER_NAME, ctypes.byref(psid))
        if hr < 0 or not psid.value:
            raise SandboxError(f"DeriveAppContainerSid failed (0x{hr & 0xFFFFFFFF:08X})")

    try:
        sid_str = _sid_to_string(psid)
    except Exception:
        advapi32.FreeSid(psid)
        raise
    return psid, sid_str, created


def _system32_exe(name: str) -> str:
    sys_root = os.environ.get("SystemRoot") or r"C:\Windows"
    cand = os.path.join(sys_root, "System32", name)
    return cand if os.path.isfile(cand) else name


def _run_icacls(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [_system32_exe("icacls.exe"), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
        creationflags=_CREATE_NO_WINDOW,
    )


def _python_roots() -> list[Path]:
    roots: list[Path] = []
    for raw in (sys.base_prefix, sys.prefix):
        if raw:
            p = Path(raw).resolve()
            if p.is_dir() and p not in roots:
                roots.append(p)
    return roots


_SKIP_STDLIB_DIRS = frozenset(
    {
        "__pycache__",
        "site-packages",
        "test",
        "idlelib",
        "turtledemo",
        "ensurepip",
        "lib2to3",
        "venv",
        "tkinter",
    }
)
_ALLOWED_SITE_PKGS = ("fitz", "pymupdf")


def _set_single_dir_sid_rx(path: Path, psid: ctypes.c_void_p, *, grant: bool) -> None:
    """Grant or revoke non-inheriting `(RX)` ACL on one directory without walking children."""
    _, advapi32, kernel32 = _win32()
    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    err = advapi32.GetNamedSecurityInfoW(
        str(path),
        _SE_FILE_OBJECT,
        _DACL_SECURITY_INFORMATION,
        None,
        None,
        ctypes.byref(p_dacl),
        None,
        ctypes.byref(p_sd),
    )
    if err != 0:
        raise SandboxError(f"GetNamedSecurityInfoW({path.name}) failed ({err})")

    p_new_dacl = ctypes.c_void_p()
    try:
        ea = EXPLICIT_ACCESS_W()
        ea.grfAccessPermissions = _FILE_GENERIC_READ_EXEC if grant else 0
        ea.grfAccessMode = _SET_ACCESS if grant else _REVOKE_ACCESS
        ea.grfInheritance = _NO_INHERITANCE
        ea.Trustee.pMultipleTrustee = None
        ea.Trustee.MultipleTrusteeOperation = 0
        ea.Trustee.TrusteeForm = _TRUSTEE_IS_SID
        ea.Trustee.TrusteeType = _TRUSTEE_IS_UNKNOWN
        ea.Trustee.ptstrName = psid.value

        err = advapi32.SetEntriesInAclW(1, ctypes.byref(ea), p_dacl, ctypes.byref(p_new_dacl))
        if err != 0:
            raise SandboxError(f"SetEntriesInAclW({path.name}) failed ({err})")

        sd_buf = ctypes.create_string_buffer(64)
        if not advapi32.InitializeSecurityDescriptor(sd_buf, _SECURITY_DESCRIPTOR_REVISION):
            raise SandboxError(f"InitializeSecurityDescriptor({path.name}) failed ({ctypes.get_last_error()})")
        if not advapi32.SetSecurityDescriptorDacl(sd_buf, True, p_new_dacl, False):
            raise SandboxError(f"SetSecurityDescriptorDacl({path.name}) failed ({ctypes.get_last_error()})")
        if not advapi32.SetFileSecurityW(str(path), _DACL_SECURITY_INFORMATION, sd_buf):
            raise SandboxError(f"SetFileSecurityW({path.name}) failed ({ctypes.get_last_error()})")
    finally:
        if p_new_dacl.value:
            kernel32.LocalFree(p_new_dacl)
        if p_sd.value:
            kernel32.LocalFree(p_sd)


def _extra_site_packages() -> list[Path]:
    """Return existing user-site (`pip --user`) and venv `site-packages` directories holding fitz/pymupdf."""
    candidates: list[Path] = []
    try:
        user_sp = site.getusersitepackages()
        if isinstance(user_sp, str) and user_sp:
            candidates.append(Path(user_sp))
    except Exception:
        pass
    if sys.prefix and sys.base_prefix and Path(sys.prefix).resolve() != Path(sys.base_prefix).resolve():
        candidates.append(Path(sys.prefix) / "Lib" / "site-packages")

    seen: set[Path] = set()
    active: list[Path] = []
    for cand in candidates:
        if not cand.is_dir():
            continue
        res = cand.resolve()
        if res in seen:
            continue
        if any((res / pkg).is_dir() for pkg in _ALLOWED_SITE_PKGS):
            seen.add(res)
            active.append(res)
    return active


def _acl_targets(base_dir: Path) -> tuple[list[Path], list[tuple[str, str]]]:
    """Return `(non_inheriting_dirs, icacls_targets)` strictly needed in Read&Execute mode."""
    single_dirs: list[Path] = []
    targets: list[tuple[str, str]] = []
    seen_single: set[Path] = set()
    seen_targets: set[tuple[str, str]] = set()

    def _add_single(d: Path) -> None:
        r = d.resolve(strict=False)
        if r not in seen_single and d.is_dir():
            seen_single.add(r)
            single_dirs.append(d)

    def _add_target(spec: str, perm: str) -> None:
        key = (spec.lower(), perm)
        if key not in seen_targets:
            seen_targets.add(key)
            targets.append((spec, perm))

    for py_root in _python_roots():
        _add_single(py_root)
        py_exe = py_root / "python.exe"
        if py_exe.is_file():
            _add_target(str(py_exe), "(RX)")
        if any(py_root.glob("*.dll")):
            _add_target(str(py_root / "*.dll"), "(RX)")
        dlls_dir = py_root / "DLLs"
        if dlls_dir.is_dir():
            _add_target(str(dlls_dir), "(OI)(CI)(RX)")
        lib_dir = py_root / "Lib"
        if lib_dir.is_dir():
            _add_single(lib_dir)
            if any(lib_dir.glob("*.py")):
                _add_target(str(lib_dir / "*.py"), "(RX)")
            for sub in lib_dir.iterdir():
                if sub.is_dir() and sub.name not in _SKIP_STDLIB_DIRS:
                    _add_target(str(sub), "(OI)(CI)(RX)")
            sp_dir = lib_dir / "site-packages"
            if sp_dir.is_dir():
                _add_single(sp_dir)
                for pkg in _ALLOWED_SITE_PKGS:
                    pkg_dir = sp_dir / pkg
                    if pkg_dir.is_dir():
                        _add_target(str(pkg_dir), "(OI)(CI)(RX)")

    # Support pip --user (%APPDATA%\Python\Python3XX\site-packages) and venv site-packages
    for extra_sp in _extra_site_packages():
        _add_single(extra_sp)
        for pkg in _ALLOWED_SITE_PKGS:
            pkg_dir = extra_sp / pkg
            if pkg_dir.is_dir():
                _add_target(str(pkg_dir), "(OI)(CI)(RX)")

    # Non-inheriting RX on base_dir lets Python open explicit allowlisted .py files inside base_dir
    _add_single(base_dir)
    for rel in _WORKER_READONLY_FILES:
        fp = base_dir / rel
        if fp.is_file():
            _add_target(str(fp), "(RX)")
    return single_dirs, targets


def _mask_has_rx(mask: int) -> bool:
    has_read = bool(mask & (_FILE_READ_DATA | _GENERIC_READ | _GENERIC_ALL))
    has_exec = bool(mask & (_FILE_EXECUTE | _GENERIC_EXECUTE | _GENERIC_ALL))
    return has_read and has_exec


def _path_has_appcontainer_rx(path: Path, sid_str: str) -> bool:
    """Locale-independent Win32 DACL check for RX access by `sid_str` or ALL APPLICATION PACKAGES (S-1-15-2-1)."""
    if not path.exists():
        return False
    _, advapi32, kernel32 = _win32()

    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    err = advapi32.GetNamedSecurityInfoW(
        str(path),
        _SE_FILE_OBJECT,
        _DACL_SECURITY_INFORMATION,
        None,
        None,
        ctypes.byref(p_dacl),
        None,
        ctypes.byref(p_sd),
    )
    if err != 0 or not p_dacl.value:
        if p_sd.value:
            kernel32.LocalFree(p_sd)
        return False

    target_sids: list[ctypes.c_void_p] = []
    try:
        for s in (sid_str, _ALL_APP_PACKAGES_SID):
            p_sid = ctypes.c_void_p()
            if advapi32.ConvertStringSidToSidW(s, ctypes.byref(p_sid)) and p_sid.value:
                target_sids.append(p_sid)
        if not target_sids:
            return False

        acl_info = ACL_SIZE_INFORMATION()
        if not advapi32.GetAclInformation(
            p_dacl,
            ctypes.byref(acl_info),
            ctypes.sizeof(acl_info),
            _ACL_SIZE_INFORMATION_CLASS,
        ):
            return False

        allowed_rx = False
        sid_offset = ACCESS_ACE.SidStart.offset
        for idx in range(int(acl_info.AceCount)):
            p_ace = ctypes.c_void_p()
            if not advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or not p_ace.value:
                continue
            ace = ctypes.cast(p_ace, ctypes.POINTER(ACCESS_ACE)).contents
            if int(ace.Header.AceFlags) & _INHERIT_ONLY_ACE:
                continue
            ace_type = int(ace.Header.AceType)
            if ace_type not in (_ACCESS_ALLOWED_ACE_TYPE, _ACCESS_DENIED_ACE_TYPE):
                continue
            ace_sid = ctypes.c_void_p(p_ace.value + sid_offset)
            if not any(advapi32.EqualSid(ace_sid, tsid) for tsid in target_sids):
                continue
            mask = int(ace.Mask)
            if ace_type == _ACCESS_DENIED_ACE_TYPE and (
                mask & (_FILE_READ_DATA | _FILE_EXECUTE | _GENERIC_READ | _GENERIC_EXECUTE | _GENERIC_ALL)
            ):
                return False
            if ace_type == _ACCESS_ALLOWED_ACE_TYPE and _mask_has_rx(mask):
                allowed_rx = True
        return allowed_rx
    finally:
        for tsid in target_sids:
            kernel32.LocalFree(tsid)
        if p_sd.value:
            kernel32.LocalFree(p_sd)


def _is_under_python_roots(path: Path, py_roots: list[Path]) -> bool:
    resolved = path.resolve(strict=False)
    for root in py_roots:
        try:
            resolved.relative_to(root)
            return True
        except ValueError:
            continue
    return False


def ensure_appcontainer_ready(base_dir: Path, force_acl: bool = False) -> str:
    """Create AppContainer profile and verify strict Read-Only (RX) ACLs on Python & worker scripts."""
    _, advapi32, _ = _win32()
    base = Path(base_dir).resolve()
    py_roots = _python_roots()
    psid, sid_str, newly_created = _get_or_create_appcontainer_sid(create_if_missing=True)
    try:
        needs_grant = force_acl or newly_created
        if not needs_grant:
            check_paths = [base / rel for rel in _WORKER_READONLY_FILES]
            for py_root in py_roots:
                check_paths.append(py_root / "python.exe")
                check_paths.append(py_root / "Lib" / "site-packages" / "fitz")
                check_paths.append(py_root / "Lib" / "json")
            for extra_sp in _extra_site_packages():
                check_paths.append(extra_sp / "fitz")
            needs_grant = not all(_path_has_appcontainer_rx(p, sid_str) for p in check_paths if p.exists())

        if needs_grant:
            single_dirs, icacls_targets = _acl_targets(base)
            for dir_path in single_dirs:
                try:
                    _set_single_dir_sid_rx(dir_path, psid, grant=True)
                except SandboxError:
                    if _is_under_python_roots(dir_path, py_roots) and _path_has_appcontainer_rx(dir_path, sid_str):
                        continue
                    raise
            for target_spec, perm in icacls_targets:
                proc = _run_icacls([target_spec, "/grant", f"*{sid_str}:{perm}", "/Q"])
                if proc.returncode != 0:
                    target_path = Path(target_spec)
                    check_target = target_path.parent if "*" in target_spec else target_path
                    if _is_under_python_roots(check_target, py_roots) and _path_has_appcontainer_rx(
                        check_target, sid_str
                    ):
                        continue
                    raise SandboxError(
                        f"icacls /grant refusé sur {target_path.name} : {(proc.stderr or proc.stdout).strip()}"
                    )
        return sid_str
    finally:
        advapi32.FreeSid(psid)


def remove_appcontainer_sandbox(base_dir: Path) -> bool:
    """Remove additive AppContainer ACLs and delete the AppContainer profile cleanly."""
    userenv, advapi32, _ = _win32()
    base = Path(base_dir).resolve()
    py_roots = _python_roots()
    psid = ctypes.c_void_p()
    hr = userenv.DeriveAppContainerSidFromAppContainerName(APPCONTAINER_NAME, ctypes.byref(psid))
    if hr >= 0 and psid.value:
        try:
            sid_str = _sid_to_string(psid)
            single_dirs, icacls_targets = _acl_targets(base)
            for target_spec, _ in reversed(icacls_targets):
                _run_icacls([target_spec, "/remove:g", f"*{sid_str}", "/Q"])
            for dir_path in reversed(single_dirs):
                try:
                    _set_single_dir_sid_rx(dir_path, psid, grant=False)
                except SandboxError:
                    if _is_under_python_roots(dir_path, py_roots):
                        continue
                    raise
        finally:
            advapi32.FreeSid(psid)
    hr_del = userenv.DeleteAppContainerProfile(APPCONTAINER_NAME)
    return hr_del >= 0


def _resolve_worker_python() -> Path:
    candidates = [
        Path(sys.base_prefix) / "python.exe",
        Path(sys.prefix) / "python.exe",
        Path(sys.executable).with_name("python.exe"),
    ]
    for c in candidates:
        if c.is_file():
            return c.resolve()
    raise SandboxError("Interpréteur python.exe introuvable pour l'ouvrier sandbox.")


def _build_minimal_env_block() -> ctypes.Array[ctypes.c_wchar]:
    """Strict minimal environment for AppContainer: zero USERPROFILE/USERNAME/APPDATA leaks."""
    sys_root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
    items = sorted(
        [
            ("LOCALAPPDATA", r"C:\NonExistent"),
            ("PATH", str(Path(sys_root) / "System32")),
            ("PYTHONDONTWRITEBYTECODE", "1"),
            ("PYTHONUTF8", "1"),
            ("SystemRoot", sys_root),
            ("windir", sys_root),
        ],
        key=lambda kv: kv[0].lower(),
    )
    raw = "\0".join(f"{k}={v}" for k, v in items) + "\0\0"
    return ctypes.create_unicode_buffer(raw)


class SandboxedProcess:
    """Running AppContainer child bound to a restrictive Windows Job Object with stdio pipes."""

    def __init__(
        self,
        *,
        h_process: int,
        h_job: int,
        pid: int,
        stdin_pipe: BinaryIO,
        stdout_pipe: BinaryIO,
        stderr_pipe: BinaryIO,
    ) -> None:
        self.h_process = h_process
        self.h_job = h_job
        self.pid = pid
        self.stdin = stdin_pipe
        self.stdout = stdout_pipe
        self.stderr = stderr_pipe
        self.stderr_tail: deque[str] = deque(maxlen=32)
        self._closed = False
        self._lock = threading.Lock()
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        try:
            while True:
                line = self.stderr.readline()
                if not line:
                    break
                txt = line.decode("utf-8", errors="replace").rstrip()
                if txt:
                    self.stderr_tail.append(txt[:240])
        except Exception:
            pass

    def is_alive(self) -> bool:
        if self._closed or not self.h_process:
            return False
        _, _, kernel32 = _win32()
        rc = kernel32.WaitForSingleObject(wintypes.HANDLE(self.h_process), 0)
        return rc == 0x00000102  # WAIT_TIMEOUT -> still running

    def wait(self, timeout: float = 10.0) -> int | None:
        if not self.h_process:
            return None
        _, _, kernel32 = _win32()
        ms = 0xFFFFFFFF if timeout < 0 else max(0, int(timeout * 1000))
        rc = kernel32.WaitForSingleObject(wintypes.HANDLE(self.h_process), ms)
        if rc != 0:
            return None
        code = wintypes.DWORD(0)
        if kernel32.GetExitCodeProcess(wintypes.HANDLE(self.h_process), ctypes.byref(code)):
            return int(code.value)
        return None

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            _, _, kernel32 = _win32()
            # Kill worker/job BEFORE closing pipes so pending ReadFile/WriteFile never deadlock UCRT _close()
            if self.h_process:
                try:
                    kernel32.TerminateProcess(wintypes.HANDLE(self.h_process), 1)
                    kernel32.WaitForSingleObject(wintypes.HANDLE(self.h_process), 1000)
                except Exception:
                    pass
            if self.h_job:
                try:
                    kernel32.CloseHandle(wintypes.HANDLE(self.h_job))
                except Exception:
                    pass
                self.h_job = 0
            for stream in (self.stdin, self.stdout, self.stderr):
                try:
                    stream.close()
                except Exception:
                    pass
            try:
                self._stderr_thread.join(timeout=0.5)
            except Exception:
                pass
            if self.h_process:
                try:
                    kernel32.CloseHandle(wintypes.HANDLE(self.h_process))
                except Exception:
                    pass
                self.h_process = 0


def spawn_in_appcontainer(
    cmd: list[str],
    *,
    cwd: Path,
    base_dir: Path,
    memory_limit: int = WORKER_MEMORY_LIMIT,
) -> SandboxedProcess:
    """Spawn `cmd` strictly inside the 0-capability AppContainer and lock it with a Job Object."""
    ensure_appcontainer_ready(base_dir)
    _, advapi32, kernel32 = _win32()
    psid, _, _ = _get_or_create_appcontainer_sid(create_if_missing=False)

    sa = SECURITY_ATTRIBUTES(
        nLength=ctypes.sizeof(SECURITY_ATTRIBUTES),
        lpSecurityDescriptor=None,
        bInheritHandle=True,
    )

    stdin_r = wintypes.HANDLE()
    stdin_w = wintypes.HANDLE()
    stdout_r = wintypes.HANDLE()
    stdout_w = wintypes.HANDLE()
    stderr_r = wintypes.HANDLE()
    stderr_w = wintypes.HANDLE()

    all_raw_handles: list[wintypes.HANDLE] = []
    attr_buf = None
    attr_initialized = False
    h_job = None
    pi = PROCESS_INFORMATION()

    try:
        for h_r, h_w in ((stdin_r, stdin_w), (stdout_r, stdout_w), (stderr_r, stderr_w)):
            if not kernel32.CreatePipe(ctypes.byref(h_r), ctypes.byref(h_w), ctypes.byref(sa), 0):
                raise SandboxError(f"CreatePipe failed ({ctypes.get_last_error()})")
            all_raw_handles.extend([h_r, h_w])

        # Parent sides must NOT be inherited by child
        for parent_h in (stdin_w, stdout_r, stderr_r):
            if not kernel32.SetHandleInformation(parent_h, _HANDLE_FLAG_INHERIT, 0):
                raise SandboxError(f"SetHandleInformation failed ({ctypes.get_last_error()})")

        attr_size = ctypes.c_size_t(0)
        kernel32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(attr_size))
        attr_buf = ctypes.create_string_buffer(attr_size.value)
        if not kernel32.InitializeProcThreadAttributeList(attr_buf, 2, 0, ctypes.byref(attr_size)):
            raise SandboxError(f"InitializeProcThreadAttributeList failed ({ctypes.get_last_error()})")
        attr_initialized = True

        # Keep security caps + handle array alive until after CreateProcessW returns!
        sec_caps = SECURITY_CAPABILITIES(
            AppContainerSid=psid.value,
            Capabilities=None,
            CapabilityCount=0,
            Reserved=0,
        )
        if not kernel32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            _PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
            ctypes.byref(sec_caps),
            ctypes.sizeof(sec_caps),
            None,
            None,
        ):
            raise SandboxError(f"UpdateProcThreadAttribute(SEC_CAPS) failed ({ctypes.get_last_error()})")

        inherit_list = (wintypes.HANDLE * 3)(stdin_r, stdout_w, stderr_w)
        if not kernel32.UpdateProcThreadAttribute(
            attr_buf,
            0,
            _PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherit_list,
            ctypes.sizeof(inherit_list),
            None,
            None,
        ):
            raise SandboxError(f"UpdateProcThreadAttribute(HANDLE_LIST) failed ({ctypes.get_last_error()})")

        si = STARTUPINFOEXW()
        si.StartupInfo.cb = ctypes.sizeof(STARTUPINFOEXW)
        si.StartupInfo.dwFlags = _STARTF_USESTDHANDLES
        si.StartupInfo.hStdInput = stdin_r
        si.StartupInfo.hStdOutput = stdout_w
        si.StartupInfo.hStdError = stderr_w
        si.lpAttributeList = ctypes.cast(attr_buf, ctypes.c_void_p)

        cmdline = subprocess.list2cmdline(cmd)
        cmdline_buf = ctypes.create_unicode_buffer(cmdline)
        env_block = _build_minimal_env_block()

        flags = (
            _EXTENDED_STARTUPINFO_PRESENT
            | _CREATE_NO_WINDOW
            | _CREATE_SUSPENDED
            | _CREATE_UNICODE_ENVIRONMENT
        )

        if not kernel32.CreateProcessW(
            None,
            cmdline_buf,
            None,
            None,
            True,
            flags,
            env_block,
            str(cwd),
            ctypes.byref(si),
            ctypes.byref(pi),
        ):
            raise SandboxError(f"CreateProcessW AppContainer failed ({ctypes.get_last_error()})")

        h_job = kernel32.CreateJobObjectW(None, None)
        if not h_job:
            raise SandboxError(f"CreateJobObjectW failed ({ctypes.get_last_error()})")

        job_ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        job_ext.BasicLimitInformation.LimitFlags = (
            _JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            | _JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | _JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
            | _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        )
        job_ext.BasicLimitInformation.ActiveProcessLimit = 1
        job_ext.ProcessMemoryLimit = memory_limit

        if not kernel32.SetInformationJobObject(
            h_job, _JobObjectExtendedLimitInformation, ctypes.byref(job_ext), ctypes.sizeof(job_ext)
        ):
            raise SandboxError(f"SetInformationJobObject(EXT) failed ({ctypes.get_last_error()})")

        ui_rest = JOBOBJECT_BASIC_UI_RESTRICTIONS(UIRestrictionsClass=_JOB_OBJECT_UILIMIT_ALL)
        if not kernel32.SetInformationJobObject(
            h_job, _JobObjectBasicUIRestrictions, ctypes.byref(ui_rest), ctypes.sizeof(ui_rest)
        ):
            raise SandboxError(f"SetInformationJobObject(UI) failed ({ctypes.get_last_error()})")

        if not kernel32.AssignProcessToJobObject(h_job, pi.hProcess):
            raise SandboxError(f"AssignProcessToJobObject failed ({ctypes.get_last_error()})")

        if kernel32.ResumeThread(pi.hThread) == 0xFFFFFFFF:
            raise SandboxError(f"ResumeThread failed ({ctypes.get_last_error()})")

        kernel32.CloseHandle(pi.hThread)
        pi.hThread = None

        # Close child ends in parent immediately so EOF works properly
        for child_h in (stdin_r, stdout_w, stderr_w):
            all_raw_handles.remove(child_h)
            kernel32.CloseHandle(child_h)

        # Transfer parent handles sequentially so no handle can be double-closed on failure
        all_raw_handles.remove(stdin_w)
        fd_in = msvcrt.open_osfhandle(int(stdin_w.value), os.O_WRONLY | os.O_BINARY)
        in_pipe = os.fdopen(fd_in, "wb", buffering=0)

        all_raw_handles.remove(stdout_r)
        fd_out = msvcrt.open_osfhandle(int(stdout_r.value), os.O_RDONLY | os.O_BINARY)
        out_pipe = os.fdopen(fd_out, "rb", buffering=0)

        all_raw_handles.remove(stderr_r)
        fd_err = msvcrt.open_osfhandle(int(stderr_r.value), os.O_RDONLY | os.O_BINARY)
        err_pipe = os.fdopen(fd_err, "rb", buffering=0)

        h_proc_int = int(pi.hProcess)
        h_job_int = int(h_job)
        pi.hProcess = None
        h_job = None

        return SandboxedProcess(
            h_process=h_proc_int,
            h_job=h_job_int,
            pid=int(pi.dwProcessId),
            stdin_pipe=in_pipe,
            stdout_pipe=out_pipe,
            stderr_pipe=err_pipe,
        )
    except Exception:
        if pi.hThread:
            kernel32.CloseHandle(pi.hThread)
        if pi.hProcess:
            kernel32.TerminateProcess(pi.hProcess, 1)
            kernel32.CloseHandle(pi.hProcess)
        if h_job:
            kernel32.CloseHandle(h_job)
        for h in all_raw_handles:
            if h and h.value:
                kernel32.CloseHandle(h)
        raise
    finally:
        if attr_initialized and attr_buf is not None:
            kernel32.DeleteProcThreadAttributeList(attr_buf)
        advapi32.FreeSid(psid)


# --- Binary Frame Protocol -------------------------------------------------------


def _read_exact(stream: BinaryIO, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = stream.read(count - len(buf))
        if not chunk:
            raise EOFError("Flux IPC interrompu.")
        buf.extend(chunk)
    return bytes(buf)


def write_frame(stream: BinaryIO, meta: dict[str, Any], blobs: list[bytes] | None = None) -> None:
    meta_bytes = json.dumps(meta, ensure_ascii=False).encode("utf-8")
    if len(meta_bytes) > MAX_META_BYTES:
        raise ValueError("En-tête IPC trop volumineux.")
    blob_list = list(blobs or [])
    if len(blob_list) > MAX_FRAME_BLOBS:
        raise ValueError("Trop de blocs binaires IPC.")
    total_blobs = sum(len(b) for b in blob_list)
    if total_blobs > MAX_FRAME_TOTAL_BYTES:
        raise ValueError("Volume binaire IPC dépassé.")

    header = struct.pack("<I", len(meta_bytes))
    cnt_hdr = struct.pack("<I", len(blob_list))
    stream.write(header)
    stream.write(meta_bytes)
    stream.write(cnt_hdr)
    for blob in blob_list:
        stream.write(struct.pack("<I", len(blob)))
        if blob:
            stream.write(blob)
    stream.flush()


def read_frame(stream: BinaryIO) -> tuple[dict[str, Any], list[bytes]]:
    meta_len_raw = _read_exact(stream, 4)
    (meta_len,) = struct.unpack("<I", meta_len_raw)
    if meta_len > MAX_META_BYTES:
        raise ValueError("En-tête IPC reçu hors limites.")
    meta_bytes = _read_exact(stream, meta_len)
    meta = json.loads(meta_bytes.decode("utf-8"))
    if not isinstance(meta, dict):
        raise ValueError("En-tête IPC invalide.")

    (blob_count,) = struct.unpack("<I", _read_exact(stream, 4))
    if blob_count > MAX_FRAME_BLOBS:
        raise ValueError("Nombre de blocs IPC hors limites.")

    blobs: list[bytes] = []
    total_bytes = 0
    for _ in range(blob_count):
        (blen,) = struct.unpack("<I", _read_exact(stream, 4))
        total_bytes += blen
        if total_bytes > MAX_FRAME_TOTAL_BYTES:
            raise ValueError("Volume de réponse IPC hors limites.")
        blobs.append(_read_exact(stream, blen) if blen else b"")
    return meta, blobs


class SandboxedPdfBridge:
    """Thread-safe bridge supervising the persistent AppContainer PDF worker."""

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = Path(base_dir).resolve()
        self._lock = threading.Lock()
        self._proc: SandboxedProcess | None = None
        self._closed = False

    def _start_worker_locked(self) -> SandboxedProcess:
        py_exe = _resolve_worker_python()
        worker_script = self.base_dir / "sandbox_worker.py"
        if not worker_script.is_file():
            raise SandboxError("Script sandbox_worker.py introuvable.")
        argv = [str(py_exe), "-S", "-B", "-I", str(worker_script)]
        for extra_sp in _extra_site_packages():
            argv.extend(["--extra-site", str(extra_sp)])
        proc = spawn_in_appcontainer(
            argv,
            cwd=self.base_dir,
            base_dir=self.base_dir,
        )
        # Verify worker responsiveness immediately with a bounded timeout
        hs_res: list[Any] = []
        hs_err: list[BaseException] = []
        hs_done = threading.Event()

        def _handshake() -> None:
            try:
                write_frame(proc.stdin, {"op": "ping", "params": {}})
                hs_res.append(read_frame(proc.stdout))
            except BaseException as exc:
                hs_err.append(exc)
            finally:
                hs_done.set()

        hs_thread = threading.Thread(target=_handshake, daemon=True)
        hs_thread.start()
        if not hs_done.wait(timeout=WORKER_HANDSHAKE_TIMEOUT):
            proc.close()
            hs_thread.join(timeout=0.5)
            raise SandboxError(
                f"Délai dépassé lors du handshake sandbox PDF ({int(WORKER_HANDSHAKE_TIMEOUT)} s)."
            )
        if hs_err:
            stderr_hint = " | ".join(proc.stderr_tail) if proc.stderr_tail else ""
            proc.close()
            raise SandboxError(
                f"Échec handshake sandbox PDF : {hs_err[0]}" + (f" ({stderr_hint})" if stderr_hint else "")
            ) from hs_err[0]
        meta, _ = hs_res[0]
        if not meta.get("ok"):
            detail = meta.get("error") or "Échec démarrage ouvrier sandbox."
            proc.close()
            raise SandboxError(detail)
        self._proc = proc
        return proc

    def warmup(self) -> None:
        """Start the AppContainer worker early without failing on concurrent close."""
        with self._lock:
            if self._closed:
                return
            if self._proc is None or not self._proc.is_alive():
                try:
                    self._start_worker_locked()
                except Exception:
                    pass

    def _kill_worker_locked(self) -> None:
        if self._proc is not None:
            self._proc.close()
            self._proc = None

    def call(
        self,
        op: str,
        params: dict[str, Any] | None = None,
        blobs: list[bytes] | None = None,
        timeout: float = WORKER_CALL_TIMEOUT,
    ) -> tuple[dict[str, Any], list[bytes]]:
        with self._lock:
            if self._closed:
                raise SandboxError("Bridge sandbox fermé.")
            if self._proc is None or not self._proc.is_alive():
                self._kill_worker_locked()
                self._start_worker_locked()

            proc = self._proc
            assert proc is not None

            result_box: list[Any] = []
            err_box: list[BaseException] = []
            done = threading.Event()

            def _rpc() -> None:
                try:
                    write_frame(proc.stdin, {"op": op, "params": params or {}}, blobs)
                    result_box.append(read_frame(proc.stdout))
                except BaseException as exc:
                    err_box.append(exc)
                finally:
                    done.set()

            th = threading.Thread(target=_rpc, daemon=True)
            th.start()
            if not done.wait(timeout=timeout):
                self._kill_worker_locked()
                th.join(timeout=0.5)
                raise TimeoutError(f"Délai dépassé dans la sandbox PDF ({int(timeout)} s).")

            if err_box:
                exc = err_box[0]
                stderr_hint = " | ".join(proc.stderr_tail) if proc.stderr_tail else ""
                self._kill_worker_locked()
                raise SandboxError(
                    f"Erreur communication sandbox PDF : {exc}" + (f" ({stderr_hint})" if stderr_hint else "")
                ) from exc

            resp_meta, resp_blobs = result_box[0]
            if not resp_meta.get("ok"):
                err_type = resp_meta.get("err_type") or "RuntimeError"
                msg = str(resp_meta.get("error") or "Erreur interne ouvrier sandbox.")
                if err_type == "ValueError":
                    raise ValueError(msg)
                if err_type == "IndexError":
                    raise IndexError(msg)
                if err_type == "KeyError":
                    raise KeyError(msg)
                if err_type == "TypeError":
                    raise TypeError(msg)
                raise RuntimeError(msg)

            return resp_meta.get("data") or {}, resp_blobs

    def close(self) -> None:
        with self._lock:
            self._closed = True
            self._kill_worker_locked()
