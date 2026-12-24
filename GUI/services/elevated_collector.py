from __future__ import annotations

import argparse
import base64
import ctypes
import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from ctypes import wintypes
from datetime import datetime, timezone
from pathlib import Path
from queue import Queue
from typing import Any, BinaryIO


CONTROL_DIRECTORY_PREFIX = "custos-elevated-"
UAC_CANCELLED_EXIT_CODE = 1223
COLLECTOR_CANCELLED_EXIT_CODE = 130
RELAY_ERROR_EXIT_CODE = 125
SEE_MASK_NOCLOSEPROCESS = 0x00000040
WAIT_OBJECT_0 = 0
WAIT_TIMEOUT = 258
SW_HIDE = 0
CANCEL_GRACE_SECONDS = 10
ALLOWED_ENVIRONMENT_OVERRIDES = {
    "CUSTOS_OUTPUT_DIR",
    "CUSTOS_PROJECT_ROOT",
    "CUSTOS_SUITE_ROOT",
    "CUSTOS_RUN_ID",
    "CUSTOS_ACQUISITION_RUN_REFERENCE",
    "CUSTOS_CASE_ID",
    "CUSTOS_CASE_REFERENCE",
    "CUSTOS_CASE_ROOT",
    "CUSTOS_ACQUISITION_PROFILE",
    "CUSTOS_SOURCE_COMPUTER",
    "CUSTOS_TOOL_VERSION",
    "CUSTOS_COLLECTOR_STARTED_AT_UTC",
    "CUSTOS_COLLECTOR_ENDED_AT_UTC",
    "CUSTOS_PREREQUISITE_CONTEXT_FILE",
    "PYTHONUNBUFFERED",
    "DOTNET_ROOT",
    "DOTNET_ROOT_X64",
    "DOTNET_MULTILEVEL_LOOKUP",
}


class ElevationError(RuntimeError):
    pass


class _ShellExecuteInfo(ctypes.Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("fMask", wintypes.ULONG),
        ("hwnd", wintypes.HWND),
        ("lpVerb", wintypes.LPCWSTR),
        ("lpFile", wintypes.LPCWSTR),
        ("lpParameters", wintypes.LPCWSTR),
        ("lpDirectory", wintypes.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wintypes.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wintypes.LPCWSTR),
        ("hkeyClass", ctypes.c_void_p),
        ("dwHotKey", wintypes.DWORD),
        ("hIconOrMonitor", wintypes.HANDLE),
        ("hProcess", wintypes.HANDLE),
    ]


def is_windows_administrator() -> bool:
    if os.name != "nt":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError) as exc:
        raise ElevationError(f"Could not determine administrator status: {exc}") from exc


def create_control_directory() -> Path:
    return Path(tempfile.mkdtemp(prefix=CONTROL_DIRECTORY_PREFIX))


def _validated_control_directory(path: Path) -> Path:
    try:
        directory = path.resolve(strict=True)
        temporary_root = Path(tempfile.gettempdir()).resolve(strict=True)
    except OSError as exc:
        raise ElevationError(f"Collector control directory is unavailable: {path}: {exc}") from exc
    if (
        path.is_symlink()
        or directory.parent != temporary_root
        or not directory.name.startswith(CONTROL_DIRECTORY_PREFIX)
        or not directory.is_dir()
    ):
        raise ElevationError(f"Collector control directory is not an application-owned temporary folder: {path}")
    return directory


def request_cancellation(path: Path) -> None:
    directory = _validated_control_directory(path)
    marker = directory / "cancel.request"
    if marker.is_symlink():
        raise ElevationError(f"Collector cancellation marker is unsafe: {marker}")
    try:
        marker.touch(exist_ok=True)
    except OSError as exc:
        raise ElevationError(f"Could not request collector cancellation: {exc}") from exc


def cleanup_control_directory(path: Path) -> None:
    directory = _validated_control_directory(path)
    for name in ("stdout.bin", "stderr.bin", "relay-error.txt", "cancel.request"):
        child = directory / name
        if child.is_symlink():
            raise ElevationError(f"Collector control file is unsafe: {child}")
        if child.exists():
            try:
                child.unlink()
            except OSError as exc:
                raise ElevationError(f"Could not remove collector control file {child}: {exc}") from exc
    try:
        directory.rmdir()
    except OSError as exc:
        raise ElevationError(f"Could not remove collector control directory {directory}: {exc}") from exc


def encode_request(request: dict[str, Any]) -> str:
    payload = json.dumps(request, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(payload).decode("ascii").rstrip("=")


def decode_request(payload: str) -> dict[str, Any]:
    try:
        padding = "=" * (-len(payload) % 4)
        value = json.loads(base64.urlsafe_b64decode(payload + padding).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ElevationError(f"Elevated collector request is invalid: {exc}") from exc
    if not isinstance(value, dict):
        raise ElevationError("Elevated collector request must be a JSON object.")
    return value


def _write_stream(stream: BinaryIO, payload: bytes) -> None:
    stream.write(payload)
    stream.flush()


def _append_relay_error(path: Path, message: str) -> None:
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(message.rstrip() + "\n")


def _copy_pipe(
    source: BinaryIO,
    destination: Path,
    relay_error_path: Path,
    errors: Queue[str],
) -> None:
    try:
        with destination.open("wb") as target:
            while True:
                payload = source.read(64 * 1024)
                if not payload:
                    return
                target.write(payload)
                target.flush()
    except OSError as exc:
        message = f"Could not capture collector output in {destination.name}: {exc}"
        errors.put(message)
        try:
            _append_relay_error(relay_error_path, message)
        except OSError:
            pass


def _run_collector(request: dict[str, Any], control_path: Path) -> int:
    control_directory = _validated_control_directory(control_path)
    if os.name != "nt" or not is_windows_administrator():
        raise ElevationError("The elevated collector worker did not receive an administrator token.")
    if (control_directory / "cancel.request").exists():
        _append_relay_error(control_directory / "relay-error.txt", "Cancellation was requested before collection started.")
        return COLLECTOR_CANCELLED_EXIT_CODE

    try:
        project_root = Path(str(request["working_directory"])).resolve(strict=True)
        executable = Path(str(request["executable"])).resolve(strict=True)
        arguments = request["arguments"]
        environment_overrides = request.get("environment_overrides", {})
        stdin_payload = request.get("stdin_payload")
    except (KeyError, OSError, TypeError) as exc:
        raise ElevationError(f"Elevated collector request is incomplete: {exc}") from exc
    if not project_root.is_dir() or executable != Path(sys.executable).resolve():
        raise ElevationError("Elevated collector request does not use this project interpreter and working directory.")
    if (
        not isinstance(arguments, list)
        or not arguments
        or not all(isinstance(item, str) for item in arguments)
        or not isinstance(environment_overrides, dict)
        or not all(
            isinstance(key, str)
            and key in ALLOWED_ENVIRONMENT_OVERRIDES
            and isinstance(value, str)
            for key, value in environment_overrides.items()
        )
        or (stdin_payload is not None and not isinstance(stdin_payload, str))
    ):
        raise ElevationError("Elevated collector request contains unsupported arguments or environment values.")
    entrypoint = Path(arguments[0]).resolve(strict=True)
    if not entrypoint.is_relative_to(project_root) or not entrypoint.is_file():
        raise ElevationError(f"Collector entry point is outside the project or missing: {entrypoint}")

    environment = os.environ.copy()
    environment.update(environment_overrides)
    environment.pop("CUSTOS_ELEVATED_CONTROL_DIR", None)
    environment.setdefault(
        "CUSTOS_COLLECTOR_STARTED_AT_UTC",
        datetime.now(timezone.utc).isoformat(
            timespec="microseconds"
        ).replace("+00:00", "Z"),
    )
    dotnet_root = environment_overrides.get("DOTNET_ROOT")
    if dotnet_root:
        environment["PATH"] = dotnet_root + os.pathsep + environment.get("PATH", "")

    output_path = control_directory / "stdout.bin"
    error_path = control_directory / "stderr.bin"
    relay_error_path = control_directory / "relay-error.txt"
    creation_flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    try:
        collector = subprocess.Popen(
            [str(executable), *arguments],
            cwd=str(project_root),
            env=environment,
            stdin=subprocess.PIPE if stdin_payload is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=creation_flags,
        )
    except OSError as exc:
        _append_relay_error(relay_error_path, f"Could not start collector: {exc}")
        return RELAY_ERROR_EXIT_CODE

    output_errors: Queue[str] = Queue()
    if collector.stdout is None or collector.stderr is None:
        collector.kill()
        collector.wait()
        raise ElevationError("Collector output pipes could not be created.")
    readers = (
        threading.Thread(
            target=_copy_pipe,
            args=(collector.stdout, output_path, relay_error_path, output_errors),
            daemon=True,
        ),
        threading.Thread(
            target=_copy_pipe,
            args=(collector.stderr, error_path, relay_error_path, output_errors),
            daemon=True,
        ),
    )
    for reader in readers:
        reader.start()
    if stdin_payload is not None and collector.stdin is not None:
        try:
            collector.stdin.write(stdin_payload.encode("utf-8"))
            collector.stdin.close()
        except OSError as exc:
            _append_relay_error(relay_error_path, f"Could not forward collector confirmation input: {exc}")
            collector.terminate()

    cancellation_sent = False
    cancellation_deadline = 0.0
    while collector.poll() is None:
        if (control_directory / "cancel.request").exists() and not cancellation_sent:
            cancellation_sent = True
            cancellation_deadline = time.monotonic() + CANCEL_GRACE_SECONDS
            _append_relay_error(relay_error_path, "Collector cancellation requested; waiting for the collector to stop.")
            try:
                collector.send_signal(signal.CTRL_BREAK_EVENT)
            except (OSError, ValueError):
                collector.terminate()
        elif cancellation_sent and time.monotonic() >= cancellation_deadline:
            collector.kill()
        time.sleep(0.05)

    exit_code = collector.wait()
    for reader in readers:
        reader.join()
    collector.stdout.close()
    collector.stderr.close()
    if cancellation_sent:
        return COLLECTOR_CANCELLED_EXIT_CODE
    if not output_errors.empty():
        return RELAY_ERROR_EXIT_CODE
    return exit_code


def _tail_file(path: Path, offset: int, stream: BinaryIO) -> int:
    if path.is_symlink():
        raise ElevationError(f"Collector relay file is unsafe: {path}")
    try:
        with path.open("rb") as handle:
            handle.seek(offset)
            payload = handle.read()
    except FileNotFoundError:
        return offset
    except OSError as exc:
        raise ElevationError(f"Could not read collector relay file {path}: {exc}") from exc
    if payload:
        _write_stream(stream, payload)
        offset += len(payload)
    return offset


def start_elevated_process(
    executable: str,
    arguments: list[str],
    working_directory: Path,
    *,
    show: int = 1,
) -> wintypes.HANDLE:
    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_ShellExecuteInfo)]
    shell32.ShellExecuteExW.restype = wintypes.BOOL
    info = _ShellExecuteInfo()
    info.cbSize = ctypes.sizeof(_ShellExecuteInfo)
    info.fMask = SEE_MASK_NOCLOSEPROCESS
    info.lpVerb = "runas"
    info.lpFile = executable
    info.lpParameters = subprocess.list2cmdline(arguments)
    info.lpDirectory = str(working_directory)
    info.nShow = show
    if not shell32.ShellExecuteExW(ctypes.byref(info)):
        code = ctypes.get_last_error()
        raise OSError(code, ctypes.FormatError(code))
    if not info.hProcess:
        raise ElevationError("Windows did not return a handle for the elevated process.")
    return info.hProcess


def _start_elevated_worker(request: dict[str, Any], control_directory: Path) -> wintypes.HANDLE:
    encoded_request = encode_request(request)
    return start_elevated_process(
        str(request["executable"]),
        [
            "-m",
            "GUI.services.elevated_collector",
            "--elevated",
            "--request-b64",
            encoded_request,
            "--control-dir",
            str(control_directory),
        ],
        Path(str(request["working_directory"])),
        show=SW_HIDE,
    )


def _proxy_elevated_worker(request: dict[str, Any], control_path: Path) -> int:
    control_directory = _validated_control_directory(control_path)
    if (control_directory / "cancel.request").exists():
        return COLLECTOR_CANCELLED_EXIT_CODE
    _write_stream(sys.stderr.buffer, b"Requesting standard Windows UAC approval for this collector.\n")
    try:
        process_handle = _start_elevated_worker(request, control_directory)
    except OSError as exc:
        if getattr(exc, "winerror", None) == UAC_CANCELLED_EXIT_CODE or exc.errno == UAC_CANCELLED_EXIT_CODE:
            _write_stream(sys.stderr.buffer, b"Windows UAC approval was cancelled; no collection was started.\n")
            return UAC_CANCELLED_EXIT_CODE
        _write_stream(sys.stderr.buffer, f"Could not start elevated collector: {exc}\n".encode("utf-8", errors="replace"))
        return RELAY_ERROR_EXIT_CODE
    except ElevationError as exc:
        _write_stream(sys.stderr.buffer, f"{exc}\n".encode("utf-8", errors="replace"))
        return RELAY_ERROR_EXIT_CODE

    stdout_offset = 0
    stderr_offset = 0
    relay_error_offset = 0
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    try:
        while True:
            stdout_offset = _tail_file(control_directory / "stdout.bin", stdout_offset, sys.stdout.buffer)
            stderr_offset = _tail_file(control_directory / "stderr.bin", stderr_offset, sys.stderr.buffer)
            relay_error_offset = _tail_file(
                control_directory / "relay-error.txt",
                relay_error_offset,
                sys.stderr.buffer,
            )
            result = kernel32.WaitForSingleObject(process_handle, 100)
            if result == WAIT_OBJECT_0:
                break
            if result != WAIT_TIMEOUT:
                code = ctypes.get_last_error()
                raise OSError(code, ctypes.FormatError(code))
        stdout_offset = _tail_file(control_directory / "stdout.bin", stdout_offset, sys.stdout.buffer)
        stderr_offset = _tail_file(control_directory / "stderr.bin", stderr_offset, sys.stderr.buffer)
        relay_error_offset = _tail_file(
            control_directory / "relay-error.txt",
            relay_error_offset,
            sys.stderr.buffer,
        )
        exit_code = wintypes.DWORD()
        if not kernel32.GetExitCodeProcess(process_handle, ctypes.byref(exit_code)):
            code = ctypes.get_last_error()
            raise OSError(code, ctypes.FormatError(code))
        return int(exit_code.value)
    finally:
        ctypes.WinDLL("kernel32", use_last_error=True).CloseHandle(process_handle)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--request-b64", required=True)
    parser.add_argument("--control-dir", required=True)
    parser.add_argument("--elevated", action="store_true")
    arguments = parser.parse_args(argv)
    try:
        request = decode_request(arguments.request_b64)
        control_directory = Path(arguments.control_dir)
        if arguments.elevated:
            return _run_collector(request, control_directory)
        if os.name != "nt":
            raise ElevationError("Standard Windows UAC elevation is available only on Windows.")
        return _proxy_elevated_worker(request, control_directory)
    except ElevationError as exc:
        _write_stream(sys.stderr.buffer, f"{exc}\n".encode("utf-8", errors="replace"))
        return RELAY_ERROR_EXIT_CODE
    except OSError as exc:
        _write_stream(sys.stderr.buffer, f"Elevated collector relay failed: {exc}\n".encode("utf-8", errors="replace"))
        return RELAY_ERROR_EXIT_CODE


if __name__ == "__main__":
    raise SystemExit(main())
