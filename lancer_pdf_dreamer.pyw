"""PDF Dreamer — Instant Silent Windows Launcher (-S stdlib server, warm shell profile, zero-trace)."""
from __future__ import annotations

import atexit
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
SHELL_PROFILE_DIR = BASE_DIR / ".browser_shell"
SHELL_LOCK_PATH = BASE_DIR / ".browser_shell.lock"

_TRACE_FILES = (
    "History",
    "History-journal",
    "Visited Links",
    "Top Sites",
    "Top Sites-journal",
    "Last Session",
    "Last Tabs",
    "Current Session",
    "Current Tabs",
    "Web Data",
    "Web Data-journal",
    "Cookies",
    "Cookies-journal",
    "Login Data",
    "Login Data-journal",
    "Shortcuts",
    "Shortcuts-journal",
    "Favicons",
    "Favicons-journal",
    "Network/Cookies",
    "Network/Cookies-journal",
    "Network/Trust Tokens",
    "Network/Trust Tokens-journal",
    "Network/Network Persistent State",
)

# Keep GPU/shader/code caches (GPUCache, DawnCache, Code Cache) so Edge never stalls recompiling shaders
_TRACE_DIRS = (
    "Cache",
    "Sessions",
    "Session Storage",
    "Local Storage",
    "IndexedDB",
    "blob_storage",
    "Service Worker",
)


def _configure_site_packages() -> None:
    """Register site-packages without executing slow site.py startup hooks (-S mode)."""
    ver_tag = f"Python{sys.version_info.major}{sys.version_info.minor}"
    candidates = [
        Path(sys.prefix) / "Lib" / "site-packages",
        Path(sys.base_prefix) / "Lib" / "site-packages",
        Path.home() / "AppData" / "Roaming" / "Python" / ver_tag / "site-packages",
    ]
    for c in candidates:
        s = str(c)
        if c.is_dir() and s not in sys.path:
            sys.path.append(s)


def _silence_headless_streams() -> None:
    """Ensure pythonw.exe has valid null streams without writing traces to disk."""
    devnull = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = devnull
    if sys.stderr is None:
        sys.stderr = devnull


def _find_browser() -> str | None:
    candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    ]
    for path in candidates:
        if os.path.exists(path):
            return path
    return shutil.which("msedge") or shutil.which("chrome")


def _force_writable(func, target: str, exc_info=None) -> None:
    try:
        os.chmod(target, stat.S_IWRITE)
        func(target)
    except Exception:
        pass


def _remove_path_best_effort(target: Path) -> None:
    if not target.exists():
        return
    if target.is_dir():
        shutil.rmtree(target, ignore_errors=False, onerror=_force_writable)
        if target.exists():
            shutil.rmtree(target, ignore_errors=True)
    else:
        try:
            target.unlink()
        except OSError:
            try:
                os.chmod(target, stat.S_IWRITE)
                target.unlink()
            except OSError:
                pass


def _scrub_browser_traces(profile_dir: Path, retries: int = 1) -> None:
    """Delete session history, cookies, storages, and HTTP cache while preserving GPU/code caches."""
    default_dir = profile_dir / "Default"
    if not default_dir.is_dir():
        return
    targets = [default_dir / rel for rel in _TRACE_FILES] + [default_dir / rel for rel in _TRACE_DIRS]
    for attempt in range(max(1, retries)):
        remaining = False
        for t in targets:
            if t.exists():
                _remove_path_best_effort(t)
                if t.exists():
                    remaining = True
        if not remaining:
            return
        if attempt + 1 < retries:
            time.sleep(0.15)


def _cleanup_temp_profile(path: Path) -> None:
    for _ in range(16):
        if not path.exists():
            return
        shutil.rmtree(path, ignore_errors=False, onerror=_force_writable)
        if not path.exists():
            return
        time.sleep(0.2)
    shutil.rmtree(path, ignore_errors=True)


def _acquire_shell_lock():
    """Return an exclusive file handle if .browser_shell is free, else None."""
    try:
        import msvcrt

        fh = open(SHELL_LOCK_PATH, "a+b")
        try:
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            return fh
        except OSError:
            fh.close()
            return None
    except Exception:
        return None


def _release_shell_lock(fh) -> None:
    if fh is None:
        return
    try:
        import msvcrt

        fh.seek(0)
        msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
    except Exception:
        pass
    try:
        fh.close()
    except Exception:
        pass


def _setup_win32_api():
    """Configure 64-bit-safe ctypes signatures for user32/kernel32 taskbar icon helpers."""
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int

    user32.LoadImageW.argtypes = [
        wintypes.HINSTANCE,
        wintypes.LPCWSTR,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.UINT,
    ]
    user32.LoadImageW.restype = wintypes.HANDLE

    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL

    user32.IsWindowVisible.argtypes = [wintypes.HWND]
    user32.IsWindowVisible.restype = wintypes.BOOL

    user32.GetWindow.argtypes = [wintypes.HWND, wintypes.UINT]
    user32.GetWindow.restype = wintypes.HWND

    user32.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetClassNameW.restype = ctypes.c_int

    user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ctypes.c_int]
    user32.GetWindowTextW.restype = ctypes.c_int

    user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    user32.GetWindowThreadProcessId.restype = wintypes.DWORD

    user32.SendMessageTimeoutW.argtypes = [
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
        wintypes.UINT,
        wintypes.UINT,
        ctypes.c_void_p,
    ]
    user32.SendMessageTimeoutW.restype = ctypes.c_ssize_t

    wndenum_proc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = [wndenum_proc, wintypes.LPARAM]
    user32.EnumWindows.restype = wintypes.BOOL

    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE

    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL

    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    return ctypes, wintypes, user32, kernel32, wndenum_proc


def _is_pid_active(ctypes_mod, wintypes_mod, kernel32, pid: int) -> bool:
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    STILL_ACTIVE = 259
    hproc = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, wintypes_mod.DWORD(pid))
    if not hproc:
        return False
    try:
        code = wintypes_mod.DWORD(0)
        if not kernel32.GetExitCodeProcess(hproc, ctypes_mod.byref(code)):
            return False
        return int(code.value) == STILL_ACTIVE
    finally:
        kernel32.CloseHandle(hproc)


def _apply_win32_taskbar_icon(
    browser_pid: int,
    ico_path: Path,
    stop_event: threading.Event,
    icon_handles: list[int],
    icon_lock: threading.Lock | None = None,
) -> None:
    """Override Edge async page favicon with crisp native-metric Win32 icons via WM_SETICON."""
    if not ico_path.is_file():
        return
    lock = icon_lock or threading.Lock()
    try:
        ctypes_mod, wintypes_mod, user32, kernel32, wndenum_proc = _setup_win32_api()
        cx_big = max(16, int(user32.GetSystemMetrics(11)))
        cy_big = max(16, int(user32.GetSystemMetrics(12)))
        cx_sm = max(16, int(user32.GetSystemMetrics(49)))
        cy_sm = max(16, int(user32.GetSystemMetrics(50)))

        hicon_big = user32.LoadImageW(None, str(ico_path), 1, cx_big, cy_big, 0x0010)
        hicon_small = user32.LoadImageW(None, str(ico_path), 1, cx_sm, cy_sm, 0x0010)
        with lock:
            if stop_event.is_set():
                if hicon_big:
                    user32.DestroyIcon(wintypes_mod.HICON(int(hicon_big)))
                if hicon_small:
                    user32.DestroyIcon(wintypes_mod.HICON(int(hicon_small)))
                return
            if hicon_big:
                icon_handles.append(int(hicon_big))
            if hicon_small:
                icon_handles.append(int(hicon_small))
            if not (hicon_big or hicon_small):
                return

        def find_app_windows() -> list[int]:
            pid_matches: list[int] = []
            title_matches: list[int] = []
            cls_buf = ctypes_mod.create_unicode_buffer(128)
            txt_buf = ctypes_mod.create_unicode_buffer(256)
            allow_title_fallback = not _is_pid_active(ctypes_mod, wintypes_mod, kernel32, browser_pid)

            def _cb(hwnd, _lparam) -> bool:
                if not user32.IsWindowVisible(hwnd):
                    return True
                if user32.GetWindow(hwnd, 4):  # GW_OWNER == 4 -> top-level unowned only
                    return True
                cls_len = user32.GetClassNameW(hwnd, cls_buf, 128)
                if cls_len <= 0 or cls_buf.value != "Chrome_WidgetWin_1":
                    return True
                pid = wintypes_mod.DWORD(0)
                user32.GetWindowThreadProcessId(hwnd, ctypes_mod.byref(pid))
                if int(pid.value) == int(browser_pid):
                    pid_matches.append(int(hwnd))
                elif allow_title_fallback:
                    txt_len = user32.GetWindowTextW(hwnd, txt_buf, 256)
                    if txt_len > 0 and txt_buf.value.strip() == "PDF Dreamer":
                        title_matches.append(int(hwnd))
                return True

            cb = wndenum_proc(_cb)
            user32.EnumWindows(cb, 0)
            return pid_matches if pid_matches else title_matches

        def push_icons(hwnds: list[int]) -> None:
            WM_SETICON = 0x0080
            SMTO_ABORTIFHUNG = 0x0002
            with lock:
                if stop_event.is_set() or not icon_handles:
                    return
                active = set(icon_handles)
                big_val = int(hicon_big) if (hicon_big and int(hicon_big) in active) else 0
                sm_val = int(hicon_small) if (hicon_small and int(hicon_small) in active) else 0
                for hwnd in hwnds:
                    if big_val:
                        user32.SendMessageTimeoutW(
                            hwnd, WM_SETICON, 1, big_val, SMTO_ABORTIFHUNG, 150, None
                        )
                    if sm_val:
                        user32.SendMessageTimeoutW(
                            hwnd, WM_SETICON, 0, sm_val, SMTO_ABORTIFHUNG, 150, None
                        )

        found_hwnds: list[int] = []
        deadline = time.monotonic() + 8.0
        while not stop_event.is_set() and time.monotonic() < deadline:
            found_hwnds = find_app_windows()
            if found_hwnds:
                push_icons(found_hwnds)
                break
            stop_event.wait(timeout=0.15)

        if not found_hwnds or stop_event.is_set():
            return

        # Re-apply after async browser favicon updates (+0.6s, +1.5s, +3.0s)
        for delta in (0.6, 0.9, 1.5):
            if stop_event.wait(timeout=delta):
                break
            current = find_app_windows() or found_hwnds
            push_icons(current)
    except Exception:
        pass


def _destroy_win32_icons(icon_handles: list[int]) -> None:
    if not icon_handles:
        return
    try:
        import ctypes
        from ctypes import wintypes

        user32 = ctypes.WinDLL("user32", use_last_error=True)
        user32.DestroyIcon.argtypes = [wintypes.HICON]
        user32.DestroyIcon.restype = wintypes.BOOL
        while icon_handles:
            h = icon_handles.pop()
            if h:
                try:
                    user32.DestroyIcon(wintypes.HICON(h))
                except Exception:
                    pass
    except Exception:
        pass


def _wait_heartbeat_end(server, stop_event: threading.Event) -> None:
    """Stop server promptly once browser tab stops sending 5s heartbeats."""
    while not stop_event.is_set():
        client_seen, age = server.get_heartbeat_status()
        if client_seen and age > 18.0:
            break
        if (not client_seen) and age > 45.0:
            break
        stop_event.wait(timeout=1.0)


def _has_reparse_point_in_tree(candidate: Path) -> bool:
    """Walk file and every non-root ancestor directory checking Windows FILE_ATTRIBUTE_REPARSE_POINT."""
    try:
        st = os.lstat(candidate)
        if getattr(st, "st_file_attributes", 0) & 0x0400:
            return True
    except OSError:
        return True
    for parent in candidate.parents:
        if len(parent.parts) <= 1:
            break
        try:
            st = os.lstat(parent)
            if getattr(st, "st_file_attributes", 0) & 0x0400:
                return True
        except OSError:
            return True
    return False


def _validate_initial_pdf(argv: list[str]) -> Path | None:
    if len(argv) < 2:
        return None
    raw_arg = str(argv[1] or "").strip()
    if len(raw_arg) < 5:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch == '"' for ch in raw_arg):
        return None
    if raw_arg.find(":", 2) != -1:
        return None
    low = raw_arg.lower()
    if (
        raw_arg.startswith("\\\\")
        or raw_arg.startswith("//")
        or raw_arg.startswith("\\\\?\\")
        or raw_arg.startswith("\\\\.\\")
        or "://" in raw_arg
        or low.startswith("file:")
    ):
        return None
    if (
        not raw_arg[0].isascii()
        or not raw_arg[0].isalpha()
        or raw_arg[1] != ":"
        or raw_arg[2] not in ("\\", "/")
    ):
        return None
    candidate = Path(raw_arg)
    if _has_reparse_point_in_tree(candidate):
        return None
    try:
        resolved = candidate.resolve(strict=True)
    except Exception:
        return None
    if str(resolved).startswith("\\\\") or resolved.suffix.lower() != ".pdf":
        return None
    if not resolved.is_file():
        return None
    if resolved.stat().st_size > 150 * 1024 * 1024:
        return None
    try:
        with resolved.open("rb") as f:
            head = f.read(1024)
        if b"%PDF-" not in head:
            return None
    except Exception:
        return None
    return resolved


def main() -> None:
    _silence_headless_streams()
    _configure_site_packages()
    os.chdir(str(BASE_DIR))
    if str(BASE_DIR) not in sys.path:
        sys.path.insert(0, str(BASE_DIR))

    from security import generate_session_token
    from app import create_server

    token = generate_session_token()
    initial_pdf = _validate_initial_pdf(sys.argv)

    lock_fh = _acquire_shell_lock()
    if lock_fh is not None:
        SHELL_PROFILE_DIR.mkdir(parents=True, exist_ok=True)
        profile_dir = SHELL_PROFILE_DIR
        using_shell_profile = True
        _scrub_browser_traces(profile_dir, retries=1)
        atexit.register(_scrub_browser_traces, profile_dir, 8)
        atexit.register(_release_shell_lock, lock_fh)
    else:
        profile_dir = Path(tempfile.mkdtemp(prefix="pdf_dreamer_profile_"))
        using_shell_profile = False
        atexit.register(_cleanup_temp_profile, profile_dir)

    stop_event = threading.Event()
    server_holder: list = []

    def trigger_shutdown() -> None:
        stop_event.set()
        if server_holder:
            try:
                server_holder[0].clear_session()
                server_holder[0].shutdown()
            except Exception:
                pass

    server = create_server(
        session_token=token,
        bound_port=0,
        initial_pdf_path=initial_pdf,
        shutdown_callback=trigger_shutdown,
    )
    server_holder.append(server)

    srv_thread = threading.Thread(
        target=lambda: server.serve_forever(poll_interval=0.1),
        daemon=True,
    )
    srv_thread.start()

    app_url = f"http://127.0.0.1:{server.bound_port}/?token={token}"
    browser = _find_browser()
    icon_handles: list[int] = []
    icon_lock = threading.Lock()
    icon_thread: threading.Thread | None = None

    try:
        # Launch browser immediately; warm up AppContainer sandbox in parallel while Edge initializes window
        if browser:
            args = [
                browser,
                f"--app={app_url}",
                "--window-size=1440,900",
                f"--user-data-dir={profile_dir}",
                "--disk-cache-size=1",
                "--media-cache-size=1",
                "--disable-extensions",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-sync",
                "--disable-background-networking",
                "--disable-component-update",
                "--disable-features=msEdgeSidebarV2,EdgeCollections,msHubApps,msEdgeShoppingAssistant,msEdgeWallet,msEdgeTranslate",
            ]
            proc = subprocess.Popen(
                args,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            threading.Thread(target=server.warmup_sandbox, daemon=True).start()
            ico_path = BASE_DIR / "pdf_dreamer.ico"
            icon_thread = threading.Thread(
                target=_apply_win32_taskbar_icon,
                args=(proc.pid, ico_path, stop_event, icon_handles, icon_lock),
                daemon=True,
            )
            icon_thread.start()
            t_start = time.monotonic()
            proc.wait()
            elapsed = time.monotonic() - t_start
            if elapsed < 2.0:
                _wait_heartbeat_end(server, stop_event)
        else:
            import webbrowser

            threading.Thread(target=server.warmup_sandbox, daemon=True).start()
            webbrowser.open(app_url)
            _wait_heartbeat_end(server, stop_event)
    finally:
        stop_event.set()
        if icon_thread is not None:
            icon_thread.join(timeout=1.5)
        with icon_lock:
            _destroy_win32_icons(icon_handles)
        server.shutdown()
        server.server_close()
        server.clear_session()
        srv_thread.join(timeout=3.0)

        if using_shell_profile:
            _scrub_browser_traces(profile_dir, retries=8)
            _release_shell_lock(lock_fh)
        else:
            _cleanup_temp_profile(profile_dir)


if __name__ == "__main__":
    main()
