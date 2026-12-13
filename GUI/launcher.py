from __future__ import annotations

import ctypes
import os
import sys
from pathlib import Path
from typing import Sequence

from PySide6.QtCore import QLockFile

from GUI.services.elevated_collector import (
    UAC_CANCELLED_EXIT_CODE,
    ElevationError,
    encode_request,
    is_windows_administrator,
    start_elevated_process,
)


SOURCE_CONTEXT_KEYS = (
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "USERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
)


def _launch_context() -> dict[str, str]:
    return {
        key: value
        for key in SOURCE_CONTEXT_KEYS
        if (value := os.environ.get(key))
    }


def _show_launch_error(message: str) -> None:
    if os.name == "nt":
        ctypes.windll.user32.MessageBoxW(
            None,
            message,
            "Custos Forensic Suite",
            0x10,
        )
    else:
        print(f"Custos Forensic Suite: {message}", file=sys.stderr)


def _gui_instance_is_locked() -> bool:
    local_app_data = os.environ.get("LOCALAPPDATA")
    if not local_app_data:
        raise OSError("LOCALAPPDATA is unavailable; the GUI data and instance-lock location is unknown.")
    data_directory = Path(local_app_data) / "CustosForensicSuite"
    data_directory.mkdir(parents=True, exist_ok=True)
    lock = QLockFile(str(data_directory / "gui-instance.lock"))
    if not lock.tryLock(0):
        return True
    lock.unlock()
    return False


def _close_process_handle(handle: int) -> None:
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    if not kernel32.CloseHandle(handle):
        error_code = ctypes.get_last_error()
        raise OSError(error_code, ctypes.FormatError(error_code))


def main(argv: Sequence[str] | None = None) -> int:
    project_root = Path(__file__).resolve().parents[1]
    application_arguments = list(sys.argv[1:] if argv is None else argv)
    gui_arguments = [
        "--custos-launch-context",
        encode_request(_launch_context()),
        *application_arguments,
    ]

    if os.name != "nt":
        from GUI.main import main as run_gui

        return run_gui(gui_arguments)

    try:
        if _gui_instance_is_locked():
            _show_launch_error(
                "Custos Forensic Suite is already running, or its instance lock cannot be accessed. "
                "No second window was opened."
            )
            return 0
    except OSError as exc:
        _show_launch_error(
            f"Could not check the GUI instance lock. The GUI was not started.\n\n{exc}"
        )
        return 1

    try:
        elevated = is_windows_administrator()
    except ElevationError as exc:
        _show_launch_error(f"Could not determine administrator access. The GUI was not started.\n\n{exc}")
        return 1

    if elevated:
        from GUI.main import main as run_gui

        return run_gui(gui_arguments)

    try:
        process_handle = start_elevated_process(
            sys.executable,
            ["-m", "GUI.main", *gui_arguments],
            project_root,
        )
    except OSError as exc:
        error_code = getattr(exc, "winerror", None) or exc.errno
        if error_code == UAC_CANCELLED_EXIT_CODE:
            _show_launch_error(
                "Windows UAC approval was cancelled. Custos Forensic Suite was not started, "
                "and no collector was run."
            )
        else:
            _show_launch_error(
                "Could not start the elevated Custos Forensic Suite process. "
                f"The GUI and collectors were not started.\n\n{exc}"
            )
        return 1
    except ElevationError as exc:
        _show_launch_error(
            f"Could not start the elevated Custos Forensic Suite process.\n\n{exc}"
        )
        return 1

    _close_process_handle(process_handle)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
