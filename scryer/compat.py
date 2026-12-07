"""Cross-platform helpers: event loop, console encoding, user data dir, operator name."""
from __future__ import annotations

import asyncio
import getpass
import os
import sys
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"
IS_MACOS = sys.platform == "darwin"
# select() on Windows handles at most 512 sockets; keep headroom for the loop's own sockets.
WINDOWS_MAX_CONCURRENCY = 450


def run_async(coro):
    """asyncio.run with the selector event loop on Windows.

    Python >= 3.12 uses loop_factory (event-loop policies are deprecated in 3.14);
    older versions fall back to WindowsSelectorEventLoopPolicy.
    """
    if IS_WINDOWS:
        if sys.version_info >= (3, 12):
            return asyncio.run(coro, loop_factory=asyncio.SelectorEventLoop)
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())  # type: ignore[attr-defined]
    return asyncio.run(coro)


def new_event_loop() -> asyncio.AbstractEventLoop:
    """A fresh loop for a worker thread; the selector loop on Windows, as in run_async."""
    return asyncio.SelectorEventLoop() if IS_WINDOWS else asyncio.new_event_loop()


def clamp_concurrency(n: int) -> int:
    return min(n, WINDOWS_MAX_CONCURRENCY) if IS_WINDOWS else n


def setup_console() -> None:
    """Never crash on non-UTF-8 consoles / redirected output (e.g. cp1252 on Windows)."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if stream and (stream.encoding or "").lower().replace("-", "") != "utf8":
                stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def user_data_dir() -> Path:
    """Writable per-user data dir (CVE dataset updates live here, not in site-packages)."""
    if IS_WINDOWS:
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return base / "Scryer"
    if IS_MACOS:
        return Path.home() / "Library" / "Application Support" / "Scryer"
    return Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "scryer"


def user_documents_dir() -> Path:
    """The user's Documents folder (follows OneDrive/folder redirection on Windows)."""
    if IS_WINDOWS:
        try:
            import ctypes
            buf = ctypes.create_unicode_buffer(260)
            if ctypes.windll.shell32.SHGetFolderPathW(None, 5, None, 0, buf) == 0 and buf.value:  # CSIDL_PERSONAL
                return Path(buf.value)
        except (AttributeError, OSError):
            pass
    return Path.home() / "Documents"


def current_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # no USER/USERNAME env and no pwd module (some Windows setups)
        return os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"


def ping_command(ip: str) -> list[str] | None:
    """Single-echo ping with ~1s timeout, per-OS flags. None if ping isn't available."""
    import ipaddress
    import shutil

    v6 = ipaddress.ip_address(ip).version == 6
    if IS_WINDOWS:
        exe = shutil.which("ping")
        return [exe, "-n", "1", "-w", "1000", ip] if exe else None
    if IS_MACOS:
        exe = shutil.which("ping6" if v6 else "ping")
        if not exe:
            return None
        return [exe, "-c", "1", ip] if v6 else [exe, "-c", "1", "-t", "1", ip]  # macOS: -t = timeout (s)
    exe = shutil.which("ping")
    return [exe, "-c", "1", "-W", "1", ip] if exe else None  # Linux iputils/busybox: -W = timeout (s)
