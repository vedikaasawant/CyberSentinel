from __future__ import annotations

import ctypes
import os
import stat
from pathlib import Path
from typing import IO, Any

from backend.app.sandbox.paths import ReparsePointError

FILE_ATTRIBUTE_REPARSE_POINT = 0x0400


def is_reparse_or_symlink(path: Path) -> bool:
    """Return True if path is a symlink, junction, or any Windows reparse point."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False
    if stat.S_ISLNK(st.st_mode):
        return True
    attrs = getattr(st, "st_file_attributes", 0)
    return bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)


def ensure_no_reparse_in_chain(root: Path, parts: tuple[str, ...]) -> None:
    """Verify neither root nor any existing path component to target is a reparse point."""
    if is_reparse_or_symlink(root):
        raise ReparsePointError(f"Sandbox root '{root}' is a symlink or reparse point.")

    current = root
    for part in parts:
        current = current / part
        if is_reparse_or_symlink(current):
            raise ReparsePointError(f"Reparse point or symlink detected at component '{part}'.")


def _get_final_path_windows(handle: int) -> str:
    """Resolve the canonical path of an open Windows file handle via GetFinalPathNameByHandleW."""
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    buf_len = 32768
    buf = ctypes.create_unicode_buffer(buf_len)
    res = kernel32.GetFinalPathNameByHandleW(ctypes.c_void_p(handle), buf, buf_len, 0)
    if res == 0 or res >= buf_len:
        err = ctypes.get_last_error()
        raise OSError(err, "GetFinalPathNameByHandleW failed")
    final_path = buf.value
    if final_path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + final_path[8:]
    if final_path.startswith("\\\\?\\"):
        return final_path[4:]
    return final_path


def verify_open_handle_path(file_obj: IO[Any], expected_path: Path) -> None:
    """Re-verify the open file descriptor's resolved path matches expected_path."""
    expected_real = os.path.normcase(os.path.realpath(expected_path))
    if os.name == "nt":
        import msvcrt

        win_handle = msvcrt.get_osfhandle(file_obj.fileno())
        actual_final = os.path.normcase(os.path.realpath(_get_final_path_windows(win_handle)))
    else:
        actual_final = os.path.normcase(os.path.realpath(file_obj.name))

    if actual_final != expected_real:
        raise ReparsePointError(
            f"Open handle path mismatch: expected '{expected_real}', got '{actual_final}'."
        )
