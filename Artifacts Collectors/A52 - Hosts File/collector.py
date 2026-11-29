"""Read-only acquisition and interpretation of the local Windows Hosts file."""

from __future__ import annotations

import argparse
import codecs
import ctypes
import datetime as dt
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, BinaryIO, Callable, Iterator

ARTIFACT_ID = "A52"
CHUNK_SIZE = 1024 * 1024
EXIT_SUCCESS = 0
EXIT_PARTIAL = 1
EXIT_FAILURE = 2
FILE_ATTRIBUTE_READONLY = 0x00000001
FILE_ATTRIBUTE_HIDDEN = 0x00000002
FILE_ATTRIBUTE_SYSTEM = 0x00000004
FILE_ATTRIBUTE_DIRECTORY = 0x00000010
FILE_ATTRIBUTE_ARCHIVE = 0x00000020
FILE_ATTRIBUTE_DEVICE = 0x00000040
FILE_ATTRIBUTE_NORMAL = 0x00000080
FILE_ATTRIBUTE_TEMPORARY = 0x00000100
FILE_ATTRIBUTE_SPARSE_FILE = 0x00000200
FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
FILE_ATTRIBUTE_COMPRESSED = 0x00000800
FILE_ATTRIBUTE_OFFLINE = 0x00001000
FILE_ATTRIBUTE_NOT_CONTENT_INDEXED = 0x00002000
FILE_ATTRIBUTE_ENCRYPTED = 0x00004000
FILE_ATTRIBUTE_INTEGRITY_STREAM = 0x00008000
FILE_ATTRIBUTE_NO_SCRUB_DATA = 0x00020000
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
GENERIC_READ = 0x80000000
FILE_SHARE_READ = 0x00000001
FILE_SHARE_WRITE = 0x00000002
FILE_SHARE_DELETE = 0x00000004
OPEN_EXISTING = 3
FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000

ATTRIBUTE_LABELS = {
    FILE_ATTRIBUTE_READONLY: "readonly",
    FILE_ATTRIBUTE_HIDDEN: "hidden",
    FILE_ATTRIBUTE_SYSTEM: "system",
    FILE_ATTRIBUTE_DIRECTORY: "directory",
    FILE_ATTRIBUTE_ARCHIVE: "archive",
    FILE_ATTRIBUTE_DEVICE: "device",
    FILE_ATTRIBUTE_NORMAL: "normal",
    FILE_ATTRIBUTE_TEMPORARY: "temporary",
    FILE_ATTRIBUTE_SPARSE_FILE: "sparse_file",
    FILE_ATTRIBUTE_REPARSE_POINT: "reparse_point",
    FILE_ATTRIBUTE_COMPRESSED: "compressed",
    FILE_ATTRIBUTE_OFFLINE: "offline",
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED: "not_content_indexed",
    FILE_ATTRIBUTE_ENCRYPTED: "encrypted",
    FILE_ATTRIBUTE_INTEGRITY_STREAM: "integrity_stream",
    FILE_ATTRIBUTE_NO_SCRUB_DATA: "no_scrub_data",
}


def _canonical_integrity_report(report):
    # Isolated embedded implementation: collector globals cannot shadow its imports.
    _inline_namespace = {}
    exec('"""Canonical post-save integrity reports; never evidence of acquisition-time hashing."""\nimport hashlib\nfrom datetime import datetime, timezone\nfrom pathlib import Path\n\n\ndef _now():\n    return datetime.now(timezone.utc).isoformat()\n\n\ndef _metadata(info):\n    return (info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_dev, info.st_ino)\n\n\ndef _read_hash(path):\n    digest = hashlib.sha256()\n    with path.open(\'rb\') as stream:\n        for chunk in iter(lambda: stream.read(1024 * 1024), b\'\'):\n            digest.update(chunk)\n    return digest.hexdigest()\n\n\ndef canonical_report(source):\n    root = Path(source[\'output_directory\']).resolve()\n    outputs = []\n    for original in source.get(\'outputs\', []):\n        entry = dict.fromkeys((\'path\', \'size_bytes\', \'sha256\', \'verification_sha256\',\n                              \'last_modified_utc\', \'hash_timestamp_utc\',\n                              \'verification_timestamp_utc\', \'verification_status\', \'error\'))\n        entry[\'path\'] = original[\'path\']\n        entry[\'verification_status\'] = \'failed\'\n        try:\n            path = (root / original[\'path\']).resolve()\n            path.relative_to(root)\n            before = path.stat()\n            metadata = _metadata(before)\n            entry[\'size_bytes\'] = before.st_size\n            entry[\'last_modified_utc\'] = datetime.fromtimestamp(before.st_mtime, timezone.utc).isoformat()\n            entry[\'sha256\'] = _read_hash(path)\n            entry[\'hash_timestamp_utc\'] = _now()\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during first read\')\n            entry[\'verification_sha256\'] = _read_hash(path)\n            entry[\'verification_timestamp_utc\'] = _now()\n            if _metadata(path.stat()) != metadata:\n                raise RuntimeError(\'Saved file metadata changed during independent verification read\')\n            if entry[\'sha256\'] != entry[\'verification_sha256\']:\n                raise RuntimeError(\'Saved-file SHA-256 mismatch between independent reads\')\n            entry[\'verification_status\'] = \'verified\'\n        except (OSError, ValueError, RuntimeError) as exc:\n            entry[\'error\'] = str(exc)\n        outputs.append(entry)\n    failed = any(item[\'verification_status\'] == \'failed\' for item in outputs)\n    return {\n        \'schema_version\': 1,\n        \'artifact_id\': source.get(\'artifact_id\'),\n        \'artifact_name\': source.get(\'artifact_name\') or root.name.removesuffix(\'_Output\'),\n        \'collector\': source.get(\'collector\', \'collector.py\'),\n        \'hash_algorithm\': \'SHA-256\',\n        \'verification_status\': \'failed\' if failed else \'verified\' if outputs else \'not_run\',\n        \'verification_method\': \'Two independent reads of saved output files; SHA-256 comparison and size, mtime, ctime, device and file identity stability checks. Not acquisition-time hashing.\',\n        \'collection_started_at_utc\': source.get(\'collection_started_at_utc\'),\n        \'collection_ended_at_utc\': source.get(\'collection_ended_at_utc\'),\n        \'collection_status\': \'partial\' if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_status\'),\n        \'collection_exit_code\': 1 if failed and source.get(\'collection_exit_code\') == 0 else source.get(\'collection_exit_code\'),\n        \'output_directory\': str(root),\n        \'outputs\': sorted(outputs, key=lambda item: item[\'path\'].casefold()),\n        \'manifest\': source.get(\'consolidated_reports\', source.get(\'manifest\', {})),\n        \'error\': source.get(\'error\'),\n        \'errors\': source.get(\'errors\', []),\n        \'generated_at_utc\': _now(),\n        \'generated_at_local\': datetime.now().astimezone().isoformat(),\n    }\n', _inline_namespace)
    report.setdefault('artifact_name', _inline_namespace['Path'](__file__).resolve().parent.name.split(' - ', 1)[1])
    canonical = _inline_namespace['canonical_report'](report)
    manifest = report.get('consolidated_reports', report.get('manifest', {}))
    if manifest == {}:
        canonical.pop('manifest', None)
    else:
        canonical['manifest'] = manifest
    return canonical


def utc_now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _timestamp_pair() -> tuple[str, str]:
    moment = dt.datetime.now(dt.timezone.utc)
    utc_timestamp = moment.isoformat(timespec="microseconds").replace("+00:00", "Z")
    local_timestamp = moment.astimezone().isoformat(timespec="microseconds")
    return utc_timestamp, local_timestamp


def _filetime_to_utc(value: int | None) -> str | None:
    if value is None:
        return None
    epoch = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc)
    return (epoch + dt.timedelta(microseconds=value // 10)).isoformat(
        timespec="microseconds"
    ).replace("+00:00", "Z")


def _win_error(exc: BaseException, operation: str) -> dict[str, Any]:
    error_number = getattr(exc, "winerror", None)
    if error_number is None and isinstance(exc, OSError):
        error_number = exc.errno
    category = "access_denied" if error_number in (5, 13) else "provider_failure"
    if isinstance(exc, FileNotFoundError) or error_number in (2, 3):
        category = "missing"
    return {
        "category": category,
        "operation": operation,
        "message": str(exc),
        "native_code": error_number,
    }


def _get_kernel32() -> Any:
    if os.name != "nt":
        raise OSError("Windows source discovery is available only on Windows.")
    return ctypes.WinDLL("kernel32", use_last_error=True)


def _windows_api_path(function: Any) -> str:
    buffer = ctypes.create_unicode_buffer(32768)
    length = function(buffer, len(buffer))
    if not length:
        raise ctypes.WinError(ctypes.get_last_error())
    if length >= len(buffer):
        raise OSError("Windows directory API returned a path longer than its buffer.")
    return buffer.value


def discover_hosts_source() -> dict[str, Any]:
    """Resolve the native Windows system Hosts path without disk-wide searching."""
    kernel32 = _get_kernel32()
    get_windows_directory = kernel32.GetWindowsDirectoryW
    get_windows_directory.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    get_windows_directory.restype = ctypes.c_uint
    get_system_directory = kernel32.GetSystemDirectoryW
    get_system_directory.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    get_system_directory.restype = ctypes.c_uint
    windows_directory = Path(_windows_api_path(get_windows_directory))
    reported_system_directory = Path(_windows_api_path(get_system_directory))
    canonical_system_directory = windows_directory / "System32"

    is_wow64 = False
    wow64_method = "not_applicable_or_not_detected"
    try:
        is_wow64_process = kernel32.IsWow64Process
        is_wow64_process.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)]
        is_wow64_process.restype = ctypes.c_int
        current_process = kernel32.GetCurrentProcess()
        wow64_result = ctypes.c_int()
        if not is_wow64_process(current_process, ctypes.byref(wow64_result)):
            raise ctypes.WinError(ctypes.get_last_error())
        is_wow64 = bool(wow64_result.value)
        wow64_method = "IsWow64Process"
    except AttributeError:
        wow64_method = "IsWow64Process unavailable; redirection state unknown"

    access_system_directory = (
        windows_directory / "Sysnative" if is_wow64 else canonical_system_directory
    )
    actual_source = access_system_directory / "drivers" / "etc" / "hosts"
    discrepancy = None
    if os.path.normcase(str(reported_system_directory)) != os.path.normcase(
        str(canonical_system_directory)
    ):
        discrepancy = {
            "reported_system_directory": str(reported_system_directory),
            "native_system_directory_expected": str(canonical_system_directory),
            "explanation": (
                "GetSystemDirectoryW returned a process-view path different from "
                "the native System32 directory; the native path was selected."
            ),
        }
    return {
        "source_path": str(actual_source),
        "canonical_source_path": str(
            canonical_system_directory / "drivers" / "etc" / "hosts"
        ),
        "source_resolution_method": (
            "GetWindowsDirectoryW + GetSystemDirectoryW + IsWow64Process; "
            "System32 path derived from the returned Windows directory"
        ),
        "windows_directory": str(windows_directory),
        "reported_system_directory": str(reported_system_directory),
        "canonical_system_directory": str(canonical_system_directory),
        "access_system_directory": str(access_system_directory),
        "wow64_process": is_wow64 if wow64_method == "IsWow64Process" else None,
        "wow64_detection_method": wow64_method,
        "configuration_discrepancy": discrepancy,
        "configuration_check": (
            "not_needed; no TCP/IP DatabasePath override was consulted"
        ),
    }


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", ctypes.c_uint32), ("dwHighDateTime", ctypes.c_uint32)]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", ctypes.c_uint32),
        ("ftCreationTime", _FILETIME),
        ("ftLastAccessTime", _FILETIME),
        ("ftLastWriteTime", _FILETIME),
        ("dwVolumeSerialNumber", ctypes.c_uint32),
        ("nFileSizeHigh", ctypes.c_uint32),
        ("nFileSizeLow", ctypes.c_uint32),
        ("nNumberOfLinks", ctypes.c_uint32),
        ("nFileIndexHigh", ctypes.c_uint32),
        ("nFileIndexLow", ctypes.c_uint32),
    ]


def _filetime_value(value: _FILETIME) -> int:
    return (value.dwHighDateTime << 32) | value.dwLowDateTime


def _attribute_labels(flags: int | None) -> list[str] | None:
    if flags is None:
        return None
    labels = [
        label for bit, label in ATTRIBUTE_LABELS.items()
        if flags & bit
    ]
    known_mask = 0
    for bit in ATTRIBUTE_LABELS:
        known_mask |= bit
    unknown = flags & ~known_mask
    if unknown:
        labels.append(f"unknown_bits_0x{unknown:08X}")
    return labels


def _metadata_from_lstat(path: Path) -> dict[str, Any]:
    info = path.lstat()
    attrs = getattr(info, "st_file_attributes", None)
    if attrs is None:
        attrs = FILE_ATTRIBUTE_REPARSE_POINT if stat.S_ISLNK(info.st_mode) else None
    is_reparse = (
        bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
        if attrs is not None
        else stat.S_ISLNK(info.st_mode)
    )
    return {
        "size_bytes": info.st_size,
        "creation_time_utc": dt.datetime.fromtimestamp(
            info.st_ctime, dt.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "last_write_time_utc": dt.datetime.fromtimestamp(
            info.st_mtime, dt.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "last_access_time_utc": dt.datetime.fromtimestamp(
            info.st_atime, dt.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "file_attributes_raw": attrs,
        "file_attribute_labels": _attribute_labels(attrs),
        "reparse_point": is_reparse,
        "file_id": f"0x{info.st_ino:016X}" if getattr(info, "st_ino", 0) else None,
        "volume_id": f"0x{info.st_dev:016X}" if getattr(info, "st_dev", 0) else None,
        "metadata_source": "Python os.lstat",
    }


class _SourceReader:
    """Open without following a Windows reparse point and expose handle metadata."""

    def __init__(self, path: Path):
        self.path = path
        self.handle: Any = None
        self.stream: BinaryIO | None = None
        if os.name == "nt":
            kernel32 = _get_kernel32()
            create_file = kernel32.CreateFileW
            create_file.argtypes = [
                ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                ctypes.c_void_p,
            ]
            create_file.restype = ctypes.c_void_p
            handle = create_file(
                str(path),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
                None,
            )
            if handle == INVALID_HANDLE_VALUE:
                raise ctypes.WinError(ctypes.get_last_error())
            self.handle = handle
            self.kernel32 = kernel32
        else:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode):
                raise OSError("Refusing to follow a source symbolic link/reparse point.")
            self.stream = path.open("rb")

    def metadata(self) -> dict[str, Any]:
        if os.name != "nt":
            assert self.stream is not None
            return _metadata_from_stat(os.fstat(self.stream.fileno()))
        info = _BY_HANDLE_FILE_INFORMATION()
        function = self.kernel32.GetFileInformationByHandle
        function.argtypes = [
            ctypes.c_void_p, ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION)
        ]
        function.restype = ctypes.c_int
        if not function(self.handle, ctypes.byref(info)):
            raise ctypes.WinError(ctypes.get_last_error())
        attrs = int(info.dwFileAttributes)
        size = (info.nFileSizeHigh << 32) | info.nFileSizeLow
        index = (info.nFileIndexHigh << 32) | info.nFileIndexLow
        return {
            "size_bytes": size,
            "creation_time_utc": _filetime_to_utc(
                _filetime_value(info.ftCreationTime)
            ),
            "last_write_time_utc": _filetime_to_utc(
                _filetime_value(info.ftLastWriteTime)
            ),
            "last_access_time_utc": _filetime_to_utc(
                _filetime_value(info.ftLastAccessTime)
            ),
            "file_attributes_raw": attrs,
            "file_attribute_labels": _attribute_labels(attrs),
            "reparse_point": bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT),
            "file_id": f"0x{index:016X}",
            "volume_id": f"0x{info.dwVolumeSerialNumber:08X}",
            "metadata_source": "GetFileInformationByHandle",
            "number_of_links": int(info.nNumberOfLinks),
        }

    def read_chunks(self, size: int) -> Iterator[bytes]:
        if os.name != "nt":
            assert self.stream is not None
            while chunk := self.stream.read(size):
                yield chunk
            return
        read_file = self.kernel32.ReadFile
        read_file.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32), ctypes.c_void_p,
        ]
        read_file.restype = ctypes.c_int
        while True:
            buffer = ctypes.create_string_buffer(size)
            received = ctypes.c_uint32()
            if not read_file(
                self.handle, buffer, size, ctypes.byref(received), None
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            if not received.value:
                break
            yield buffer.raw[:received.value]

    def close(self) -> None:
        if os.name == "nt" and self.handle is not None:
            self.kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
            self.kernel32.CloseHandle(self.handle)
            self.handle = None
        if self.stream is not None:
            self.stream.close()
            self.stream = None


def _metadata_from_stat(info: os.stat_result) -> dict[str, Any]:
    attrs = getattr(info, "st_file_attributes", None)
    if attrs is None:
        attrs = FILE_ATTRIBUTE_REPARSE_POINT if stat.S_ISLNK(info.st_mode) else None
    return {
        "size_bytes": info.st_size,
        "creation_time_utc": dt.datetime.fromtimestamp(
            info.st_ctime, dt.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "last_write_time_utc": dt.datetime.fromtimestamp(
            info.st_mtime, dt.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "last_access_time_utc": dt.datetime.fromtimestamp(
            info.st_atime, dt.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "file_attributes_raw": attrs,
        "file_attribute_labels": _attribute_labels(attrs),
        "reparse_point": (
            bool(attrs & FILE_ATTRIBUTE_REPARSE_POINT)
            if attrs is not None
            else stat.S_ISLNK(info.st_mode)
        ),
        "file_id": f"0x{info.st_ino:016X}" if getattr(info, "st_ino", 0) else None,
        "volume_id": f"0x{info.st_dev:016X}" if getattr(info, "st_dev", 0) else None,
        "metadata_source": "Python os.fstat",
    }


def _source_observations_match(
    left: dict[str, Any] | None,
    right: dict[str, Any] | None,
) -> bool:
    if left is None or right is None:
        return left is right
    if (
        left.get("file_id") != right.get("file_id")
        or left.get("size_bytes") != right.get("size_bytes")
    ):
        return False
    left_write = left.get("last_write_time_utc")
    right_write = right.get("last_write_time_utc")
    if left_write is None or right_write is None:
        return left_write == right_write
    try:
        left_time = dt.datetime.fromisoformat(left_write.replace("Z", "+00:00"))
        right_time = dt.datetime.fromisoformat(right_write.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return left_write == right_write
    return abs(left_time - right_time) <= dt.timedelta(microseconds=1)


def _compare_files(left: Path, right: Path, chunk_size: int = CHUNK_SIZE) -> dict[str, Any]:
    compared = 0
    try:
        with left.open("rb") as left_stream, right.open("rb") as right_stream:
            while True:
                left_chunk = left_stream.read(chunk_size)
                right_chunk = right_stream.read(chunk_size)
                if left_chunk != right_chunk:
                    return {
                        "verified": False,
                        "bytes_compared": compared,
                        "reason": "byte_difference",
                    }
                if not left_chunk:
                    return {
                        "verified": True,
                        "bytes_compared": compared,
                        "reason": None,
                    }
                compared += len(left_chunk)
    except OSError as exc:
        return {
            "verified": False,
            "bytes_compared": compared,
            "reason": "comparison_read_error",
            "error": _win_error(exc, "compare_saved_copy"),
        }


def acquire_binary(
    source_path: str | os.PathLike[str],
    staging_path: Path,
    *,
    chunk_size: int = CHUNK_SIZE,
    reader_factory: Callable[[Path], Any] = _SourceReader,
) -> dict[str, Any]:
    """Acquire once to a staging copy, observing handle and path metadata."""
    path = Path(source_path)
    path_before: dict[str, Any] | None = None
    try:
        path_before = _metadata_from_lstat(path)
        if path_before["reparse_point"]:
            return {
                "status": "failed",
                "bytes_acquired": 0,
                "metadata_before": path_before,
                "metadata_after": None,
                "path_metadata_before": path_before,
                "path_metadata_after": None,
                "source_changed": False,
                "errors": [{
                    "category": "reparse_point_refused",
                    "operation": "validate_source",
                    "message": "Source is a reparse point; it was not followed.",
                    "native_code": None,
                }],
            }
        reader = reader_factory(path)
    except OSError as exc:
        return {
            "status": "failed",
            "bytes_acquired": 0,
            "metadata_before": path_before,
            "metadata_after": None,
            "path_metadata_before": path_before,
            "path_metadata_after": None,
            "source_changed": False,
            "errors": [_win_error(exc, "open_source")],
        }

    acquired = 0
    errors: list[dict[str, Any]] = []
    metadata_before: dict[str, Any] | None = None
    metadata_after: dict[str, Any] | None = None
    try:
        metadata_before = reader.metadata()
        if metadata_before["reparse_point"]:
            raise PermissionError("Source is a reparse point; it was not followed.")
        if metadata_before.get("file_attributes_raw") is not None and (
            metadata_before["file_attributes_raw"] & FILE_ATTRIBUTE_DIRECTORY
        ):
            raise IsADirectoryError("The source path is a directory, not a regular file.")
        with staging_path.open("xb") as destination:
            for chunk in reader.read_chunks(chunk_size):
                destination.write(chunk)
                acquired += len(chunk)
            destination.flush()
            os.fsync(destination.fileno())
        metadata_after = reader.metadata()
    except KeyboardInterrupt:
        errors.append({
            "category": "cancelled",
            "operation": "acquire_source_bytes",
            "message": "Acquisition was interrupted by the operator.",
            "native_code": None,
        })
    except (OSError, PermissionError) as exc:
        errors.append(_win_error(exc, "acquire_source_bytes"))
    finally:
        reader.close()

    try:
        path_after = _metadata_from_lstat(path)
    except OSError as exc:
        path_after = None
        errors.append(_win_error(exc, "observe_source_after"))

    changed_reasons: list[str] = []
    if not _source_observations_match(metadata_before, metadata_after):
        changed_reasons.append("opened_file_metadata_changed_during_read")
    if not _source_observations_match(metadata_before, path_after):
        changed_reasons.append("source_path_identity_or_metadata_changed")
    if path_before and metadata_before:
        if not _source_observations_match(path_before, metadata_before):
            changed_reasons.append("source_changed_between_path_check_and_open")
    changed = bool(changed_reasons)
    if changed:
        errors.append({
            "category": "source_changed",
            "operation": "compare_source_observations",
            "message": "; ".join(changed_reasons),
            "native_code": None,
        })
    byte_count_matches = acquired == (
        metadata_before.get("size_bytes") if metadata_before else None
    )
    if not byte_count_matches:
        errors.append({
            "category": "partial_acquisition",
            "operation": "compare_acquired_byte_count",
            "message": "Bytes acquired differ from the observed starting file size.",
            "native_code": None,
        })
    fatal_acquisition_error = any(
        error.get("category") != "source_changed" for error in errors
    )
    success = (
        not fatal_acquisition_error
        and byte_count_matches
        and not changed
    )
    status = (
        "success" if success
        else "partial" if acquired > 0 or (
            byte_count_matches and metadata_before is not None
        )
        else "failed"
    )
    return {
        "status": status,
        "bytes_acquired": acquired,
        "metadata_before": metadata_before,
        "metadata_after": metadata_after,
        "path_metadata_before": path_before,
        "path_metadata_after": path_after,
        "source_changed": changed,
        "source_change_reasons": changed_reasons,
        "errors": errors,
    }


def _detect_encoding(data_path: Path) -> dict[str, Any]:
    with data_path.open("rb") as stream:
        head = stream.read(4)
    for marker, encoding, label in (
        (codecs.BOM_UTF32_LE, "utf-32-le", "UTF-32 little-endian"),
        (codecs.BOM_UTF32_BE, "utf-32-be", "UTF-32 big-endian"),
        (codecs.BOM_UTF8, "utf-8", "UTF-8"),
        (codecs.BOM_UTF16_LE, "utf-16-le", "UTF-16 little-endian"),
        (codecs.BOM_UTF16_BE, "utf-16-be", "UTF-16 big-endian"),
    ):
        if head.startswith(marker):
            return {
                "encoding": encoding,
                "bom": label,
                "bom_bytes_hex": marker.hex().upper(),
                "bom_length_bytes": len(marker),
                "detection_method": "recognized byte-order mark",
                "certainty": "BOM-indicated; content validity still checked strictly",
            }
    return {
        "encoding": "utf-8",
        "bom": None,
        "bom_bytes_hex": None,
        "bom_length_bytes": 0,
        "detection_method": "conservative UTF-8 strict attempt for unmarked bytes",
        "certainty": "not conclusively identified; successful decoding is not proof",
    }


def _split_line_ending(raw_line: str) -> tuple[str, str]:
    if raw_line.endswith("\r\n"):
        return raw_line[:-2], "CRLF"
    if raw_line.endswith("\n"):
        return raw_line[:-1], "LF"
    if raw_line.endswith("\r"):
        return raw_line[:-1], "CR"
    return raw_line, "none"


def _parse_line(line_number: int, raw_line: str) -> dict[str, Any]:
    text, ending = _split_line_ending(raw_line)
    leading_trimmed = text.lstrip(" \t")
    record: dict[str, Any] = {
        "line_number": line_number,
        "line_text": text,
        "line_ending": ending,
        "classification": None,
        "address_token": None,
        "address_valid": None,
        "address_family": None,
        "normalized_address": None,
        "hostname_tokens": [],
        "inline_comment": None,
        "syntax_warnings": [],
    }
    if not text.strip(" \t"):
        record["classification"] = "blank"
        return record
    if leading_trimmed.startswith("#"):
        record["classification"] = "comment_only"
        record["inline_comment"] = leading_trimmed
        return record

    content, marker, comment = text.partition("#")
    record["inline_comment"] = f"#{comment}" if marker else None
    tokens = content.split()
    if not tokens:
        record["classification"] = "comment_only"
        return record
    record["address_token"] = tokens[0]
    record["hostname_tokens"] = tokens[1:]
    try:
        parsed_address = ipaddress.ip_address(tokens[0])
    except ValueError:
        record["address_valid"] = False
        record["classification"] = "malformed"
        record["syntax_warnings"].append("invalid_address_token")
        if not record["hostname_tokens"]:
            record["syntax_warnings"].append("no_hostname_or_alias_token")
        return record

    record["address_valid"] = True
    record["address_family"] = f"IPv{parsed_address.version}"
    record["normalized_address"] = str(parsed_address)
    if not record["hostname_tokens"]:
        record["classification"] = "malformed"
        record["syntax_warnings"].append("no_hostname_or_alias_token")
    else:
        record["classification"] = "mapping_candidate"
    if any(not token or "#" in token for token in record["hostname_tokens"]):
        record["syntax_warnings"].append("unexpected_hostname_token")
    return record


def parse_hosts_file(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Interpret the acquired copy; never normalizes or rewrites that copy."""
    copy_path = Path(path)
    encoding_info = _detect_encoding(copy_path)
    records: list[dict[str, Any]] = []
    line_endings: Counter[str] = Counter()
    warnings: list[dict[str, Any]] = []
    try:
        with copy_path.open("rb") as binary_stream:
            binary_stream.seek(encoding_info["bom_length_bytes"])
            stream = io.TextIOWrapper(
                binary_stream,
                encoding=encoding_info["encoding"],
                errors="strict",
                newline="",
            )
            for line_number, raw_line in enumerate(stream, 1):
                record = _parse_line(line_number, raw_line)
                records.append(record)
                line_endings[record["line_ending"]] += 1
                if record["syntax_warnings"]:
                    warnings.append({
                        "line_number": line_number,
                        "warnings": record["syntax_warnings"],
                    })
    except (UnicodeError, OSError) as exc:
        category = "decoding_error" if isinstance(exc, UnicodeError) else "parse_read_error"
        return {
            "status": "failed",
            "encoding": encoding_info,
            "line_ending_counts": {},
            "physical_line_count": 0,
            "classification_counts": {},
            "records": [],
            "duplicate_mappings": [],
            "conflicting_name_mappings": [],
            "warnings": [],
            "errors": [{
                "category": category,
                "operation": "decode_acquired_copy",
                "message": str(exc),
                "native_code": getattr(exc, "errno", None),
                "byte_offset": getattr(exc, "start", None),
            }],
        }

    if any("\x00" in item["line_text"] for item in records):
        warnings.append({
            "line_number": None,
            "warnings": [
                "NUL characters found; unmarked content may use an encoding other than UTF-8"
            ],
        })
    classifications = Counter(record["classification"] for record in records)
    name_occurrences: dict[str, list[dict[str, Any]]] = defaultdict(list)
    duplicate_names_on_line: list[dict[str, Any]] = []
    for record in records:
        if record["classification"] != "mapping_candidate":
            continue
        seen_on_line: set[str] = set()
        for name in record["hostname_tokens"]:
            key = name.casefold()
            name_occurrences[key].append({
                "hostname_token": name,
                "line_number": record["line_number"],
                "address": record["normalized_address"],
            })
            if key in seen_on_line:
                duplicate_names_on_line.append({
                    "hostname_token": name,
                    "line_number": record["line_number"],
                })
            seen_on_line.add(key)

    duplicates: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for occurrences in name_occurrences.values():
        by_address: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for occurrence in occurrences:
            by_address[occurrence["address"]].append(occurrence)
        if any(len(items) > 1 for items in by_address.values()):
            repeated = [item for items in by_address.values() for item in items]
            if len(repeated) > 1:
                duplicates.append({
                    "hostname_token": repeated[0]["hostname_token"],
                    "observations": repeated,
                    "interpretation": "duplicate textual mapping observation; resolver outcome not inferred",
                })
        if len(by_address) > 1:
            conflicts.append({
                "hostname_token": occurrences[0]["hostname_token"],
                "observations": occurrences,
                "interpretation": "same case-insensitive name observed with different addresses; effective resolver behavior not inferred",
            })
    if duplicate_names_on_line:
        warnings.append({
            "line_number": None,
            "warnings": ["duplicate hostname tokens occur on a single mapping line"],
            "observations": duplicate_names_on_line,
        })
    return {
        "status": "success" if not warnings else "partial",
        "encoding": encoding_info,
        "line_ending_counts": dict(line_endings),
        "physical_line_count": len(records),
        "classification_counts": dict(classifications),
        "records": records,
        "duplicate_mappings": duplicates,
        "conflicting_name_mappings": conflicts,
        "warnings": warnings,
        "errors": [],
    }


def _same_path(left: Path, right: Path) -> bool:
    return os.path.normcase(os.path.abspath(str(left))) == os.path.normcase(
        os.path.abspath(str(right))
    )


def _output_pair(
    output_dir: str | os.PathLike[str],
    source_path: str | os.PathLike[str] | None,
    *,
    overwrite: bool,
    now: dt.datetime | None = None,
) -> tuple[Path, Path]:
    output_value = os.path.expandvars(
        os.path.expanduser(os.fspath(output_dir).strip().strip('"'))
    )
    if not output_value:
        raise ValueError("Output destination cannot be empty.")
    directory = Path(output_value)
    directory = directory.resolve(strict=True)
    if not directory.is_dir():
        raise NotADirectoryError(f"Output destination is not a directory: {directory}")
    if source_path:
        source = Path(source_path).resolve(strict=False)
        if _same_path(directory, source.parent):
            raise ValueError(
                "Output folder is the source Hosts directory; choose a different folder."
            )
    hosts = directory / "hosts"
    metadata = directory / "hosts_metadata.json"
    if overwrite or (not hosts.exists() and not metadata.exists()):
        return hosts, metadata
    timestamp = (now or dt.datetime.now(dt.timezone.utc)).strftime("%Y%m%d_%H%M%S")
    while True:
        suffix = secrets.token_hex(3)
        stem = f"hosts_{timestamp}_{suffix}"
        candidate_hosts = directory / stem
        candidate_metadata = directory / f"hosts_metadata_{timestamp}_{suffix}.json"
        if not candidate_hosts.exists() and not candidate_metadata.exists():
            return candidate_hosts, candidate_metadata


def _copy_acquired_copy(stage: Path, destination: Path, *, overwrite: bool) -> None:
    mode = "wb" if overwrite else "xb"
    with stage.open("rb") as source, destination.open(mode) as target:
        shutil.copyfileobj(source, target, length=CHUNK_SIZE)
        target.flush()
        os.fsync(target.fileno())


def _pretty_json(value: Any, indent: int = 0) -> str:
    prefix = " " * indent
    if isinstance(value, dict):
        if not value:
            return "{}"
        items = [
            " " * (indent + 2)
            + json.dumps(str(key), ensure_ascii=False)
            + ": "
            + _pretty_json(item, indent + 2)
            for key, item in value.items()
        ]
        return "{\n" + ",\n".join(items) + "\n" + prefix + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        separator = ",\n\n" if all(isinstance(item, dict) for item in value) else ",\n"
        return (
            "[\n"
            + separator.join(
                " " * (indent + 2) + _pretty_json(item, indent + 2)
                for item in value
            )
            + "\n"
            + prefix
            + "]"
        )
    return json.dumps(value, ensure_ascii=False)


def write_metadata(path: Path, document: dict[str, Any], *, overwrite: bool) -> None:
    encoded = (_pretty_json(document) + "\n").encode("utf-8")
    mode = "wb" if overwrite else "xb"
    with path.open(mode) as stream:
        stream.write(encoded)
        stream.flush()
        os.fsync(stream.fileno())


def collect_hosts(
    output_dir: str | os.PathLike[str],
    *,
    source_override: str | os.PathLike[str] | None = None,
    overwrite: bool = False,
    chunk_size: int = CHUNK_SIZE,
    discover: Callable[[], dict[str, Any]] = discover_hosts_source,
    reader_factory: Callable[[Path], Any] = _SourceReader,
) -> dict[str, Any]:
    started, started_local = _timestamp_pair()
    resolution: dict[str, Any]
    discovery_errors: list[dict[str, Any]] = []
    if source_override is None:
        try:
            resolution = discover()
        except (OSError, AttributeError) as exc:
            resolution = {
                "source_path": None,
                "canonical_source_path": None,
                "source_resolution_method": "Windows API source discovery failed",
                "configuration_discrepancy": None,
                "configuration_check": "not_completed",
            }
            discovery_errors = [_win_error(exc, "discover_hosts_source")]
    else:
        override = str(Path(source_override).expanduser().absolute())
        discovery_errors = []
        resolution = {
            "source_path": override,
            "canonical_source_path": override,
            "source_resolution_method": "explicit --source command-line override",
            "windows_directory": None,
            "reported_system_directory": None,
            "canonical_system_directory": None,
            "access_system_directory": None,
            "wow64_process": None,
            "wow64_detection_method": "not_applicable to explicit source override",
            "configuration_discrepancy": None,
            "configuration_check": "not_applicable to explicit source override",
        }
    source_path = resolution["source_path"]
    try:
        hosts_path, metadata_path = _output_pair(
            output_dir, source_path, overwrite=overwrite
        )
    except (OSError, ValueError) as exc:
        raise ValueError(f"Cannot use output destination {output_dir!s}: {exc}") from exc

    fd, staging_name = tempfile.mkstemp(prefix=".a52-acquire-", dir=hosts_path.parent)
    os.close(fd)
    staging_path = Path(staging_name)
    staging_path.unlink()
    acquisition = (
        acquire_binary(
            source_path, staging_path, chunk_size=chunk_size, reader_factory=reader_factory
        )
        if source_path
        else {
            "status": "failed",
            "bytes_acquired": 0,
            "metadata_before": None,
            "metadata_after": None,
            "path_metadata_before": None,
            "path_metadata_after": None,
            "source_changed": False,
            "source_change_reasons": [],
            "errors": [],
        }
    )
    copy_verification: dict[str, Any] = {
        "verified": False,
        "bytes_compared": 0,
        "reason": "acquisition_not_available",
    }
    parsing: dict[str, Any] = {
        "status": "not_attempted",
        "errors": [],
        "records": [],
    }
    output_errors: list[dict[str, Any]] = []
    if acquisition["status"] == "failed" and acquisition["bytes_acquired"] == 0:
        acquisition_status = "failed"
    else:
        acquisition_status = acquisition["status"]
    if staging_path.exists() and (
        acquisition["bytes_acquired"] > 0 or acquisition["status"] == "success"
    ):
        try:
            _copy_acquired_copy(staging_path, hosts_path, overwrite=overwrite)
            copy_verification = _compare_files(staging_path, hosts_path, chunk_size)
            parsing = parse_hosts_file(staging_path)
        except OSError as exc:
            output_errors.append(_win_error(exc, "write_or_verify_hosts_copy"))
    staging_path.unlink(missing_ok=True)
    parsing_status = parsing["status"]
    if acquisition_status == "failed" and acquisition["bytes_acquired"] > 0:
        acquisition_status = "partial"
    if acquisition_status == "success" and not copy_verification["verified"]:
        acquisition_status = "partial"
        output_errors.append({
            "category": "copy_verification_failed",
            "operation": "verify_saved_copy",
            "message": "Saved copy could not be confirmed byte-for-byte against acquired staging bytes.",
            "native_code": None,
        })
    all_errors = (
        discovery_errors
        + acquisition["errors"]
        + parsing.get("errors", [])
        + output_errors
    )
    if acquisition_status == "failed":
        overall = "failed"
    elif (
        acquisition_status != "success"
        or parsing_status != "success"
        or output_errors
    ):
        overall = "partial"
    else:
        overall = "success"
    ended, ended_local = _timestamp_pair()
    report: dict[str, Any] = {
        "artifact_id": ARTIFACT_ID,
        "collection_started_at_utc": started,
        "collection_started_at_local": started_local,
        "collection_ended_at_utc": ended,
        "collection_ended_at_local": ended_local,
        "status": overall,
        "acquisition_status": acquisition_status,
        "parsing_status": parsing_status,
        "source_path": source_path,
        "canonical_source_path": resolution.get("canonical_source_path"),
        "source_resolution": resolution,
        "hosts_output_path": str(hosts_path) if hosts_path.exists() else None,
        "metadata_output_path": str(metadata_path),
        "filesystem_metadata": {
            "before_acquisition": acquisition.get("metadata_before"),
            "after_acquisition": acquisition.get("metadata_after"),
            "path_before_open": acquisition.get("path_metadata_before"),
            "path_after_acquisition": acquisition.get("path_metadata_after"),
            "source_is_reparse_point": (
                acquisition.get("metadata_before", {}).get("reparse_point")
                if acquisition.get("metadata_before")
                else acquisition.get("path_metadata_before", {}).get("reparse_point")
                if acquisition.get("path_metadata_before")
                else None
            ),
        },
        "bytes_acquired": acquisition["bytes_acquired"],
        "source_change_observations": {
            "source_changed": acquisition.get("source_changed"),
            "reasons": acquisition.get("source_change_reasons", []),
            "unchanged_observations_do_not_prove_atomicity": True,
        },
        "saved_copy_verification": copy_verification,
        "content_interpretation": parsing,
        "errors": all_errors,
        "limitations": [
            "The Hosts file is one input to name-resolution behavior, not its complete source.",
            "No DNS lookup, reachability test, cache query, or resolver outcome is performed.",
            "Parsing describes syntax observations only; it does not prove Windows currently uses an entry.",
            "Unchanged size, timestamps, and file identifiers do not prove an atomic or unchanged source.",
            "Reading may update last-access time depending on Windows and volume policy.",
        ],
    }
    try:
        write_metadata(metadata_path, report, overwrite=overwrite)
    except OSError as exc:
        report["status"] = "failed" if acquisition_status == "failed" else "partial"
        report["errors"].append(_win_error(exc, "write_metadata_json"))
        raise
    return report


def _interactive_output_dir() -> str:
    answer = input(
        "Enter a custom save folder, or press Enter to save in this artifact folder. "
    ).strip().strip('"')
    return answer or str(Path(__file__).resolve().parent)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Preserve and interpret the local Windows Hosts file."
    )
    parser.add_argument(
        "--output-dir",
        help="Existing folder for both outputs; suppresses the save-path prompt.",
    )
    parser.add_argument(
        "--source",
        help="Explicit source-file override for authorized testing/acquisition.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Replace the standard output pair (never the source Hosts file).",
    )
    parser.add_argument("--interactive", action="store_true", help=argparse.SUPPRESS)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    interactive = args.output_dir is None and (
        args.interactive or sys.stdin.isatty()
    )
    try:
        output_dir = (
            _interactive_output_dir()
            if interactive
            else (
                args.output_dir
                if args.output_dir is not None
                else str(Path(__file__).resolve().parent)
            )
        )
        report = collect_hosts(
            output_dir,
            source_override=args.source,
            overwrite=args.overwrite,
        )
        print(
            f"A52 {report['status']}: acquired={report.get('bytes_acquired', 0)} bytes; "
            f"hosts={report.get('hosts_output_path')}; "
            f"metadata={report.get('metadata_output_path')}"
        )
        if report["status"] == "success":
            return EXIT_SUCCESS
        if report["status"] == "partial":
            return EXIT_PARTIAL
        return EXIT_FAILURE
    except KeyboardInterrupt:
        print("A52 collection cancelled before completion.", file=sys.stderr)
        return EXIT_FAILURE
    except (OSError, ValueError, TypeError) as exc:
        print(f"A52 collection failed: {exc}", file=sys.stderr)
        return EXIT_FAILURE


def _run_with_integrity_manifest(main):
    import builtins
    import datetime as _integrity_datetime
    import hashlib as _integrity_hashlib
    import json as _integrity_json
    import os as _integrity_os
    import secrets as _integrity_secrets
    import sys as _integrity_sys
    from pathlib import Path as _IntegrityPath

    arguments = _integrity_sys.argv[1:]
    if any(argument in {"-h", "--help"} for argument in arguments):
        return main()

    launcher_output_response = None
    launcher_output_directory = None
    collector_directory = _IntegrityPath(_integrity_sys.argv[0]).resolve().parent
    artifact_id = collector_directory.name.split(" ", 1)[0]
    artifact_display_name = collector_directory.name.split(" - ", 1)[1]
    default_output_directory = collector_directory / f"{artifact_display_name}_Output"
    output_option_by_id = {
        "A01": "--output-dir", "A02": "--output", "A03": "--output",
        "A04": "--output", "A05": "--output", "A06": "--output",
        "A17": "--output-dir", "A18": "--output-dir", "A23": "--output",
        "A25": "--output", "A30": "--output", "A31": "--output",
        "A40": "--output", "A41": "--output", "A42": "--output",
        "A46": "--output", "A47": "--output", "A48": "--output",
        "A51": "--output-dir", "A52": "--output-dir",
        "A59": "--output-dir", "A66": "--output-dir",
        "A68": "--output-dir", "X14": "--output-dir",
        "X15": "--output-dir", "X16": "--output-dir",
        "X18": "--output-dir", "X20": "--output-dir",
        "X22": "--output-dir", "X23": "--output-dir",
        "X26": "--output-dir", "X29": "--output-dir",
        "X32": "--output-dir",
    }
    has_output = any(
        argument.partition("=")[0] in {
            "-o", "--out", "--output", "--output-dir", "--output-directory"
        }
        for argument in arguments
    )
    if not has_output:
        output_option = output_option_by_id.get(artifact_id)
        if output_option is None:
            raise RuntimeError(f"No launcher output option is configured for {artifact_id}.")
        selected_folder = ""
        if _integrity_os.environ.get("CUSTOS_LAUNCHER_OUTPUT_PROMPT") == "1":
            selected_folder = input(
                f"Enter a custom output folder, or press Enter for the default [{default_output_directory}]: "
            ).strip().strip("\"'")
        output_directory = _IntegrityPath(
            _integrity_os.path.expandvars(
                _integrity_os.path.expanduser(selected_folder)
            )
        ) if selected_folder else default_output_directory
        output_directory = output_directory.resolve()
        output_directory.mkdir(parents=True, exist_ok=True)
        launcher_output_directory = output_directory
        if artifact_id in {
            "A01", "A17", "A18", "A23", "A25", "A30", "A31",
            "A40", "A41", "A42", "A46", "A47", "A48", "A51",
            "A52", "A59", "A66", "A68",
        }:
            launcher_output_response = str(output_directory)
        else:
            arguments.extend((output_option, str(output_directory)))
            _integrity_sys.argv[:] = [_integrity_sys.argv[0], *arguments]

    def utc_now():
        return _integrity_datetime.datetime.now(
            _integrity_datetime.timezone.utc
        ).isoformat(timespec="microseconds").replace("+00:00", "Z")

    def snapshot(directory):
        if not directory.is_dir():
            return {}
        result = {}
        skipped = {".git", ".venv", "venv", "__pycache__", "output & validation"}
        def raise_walk_error(error):
            raise error
        for current, folders, filenames in _integrity_os.walk(
            directory, onerror=raise_walk_error
        ):
            folders[:] = [name for name in folders if name.casefold() not in skipped]
            for filename in filenames:
                path = _IntegrityPath(current) / filename
                if path.is_symlink():
                    continue
                info = path.stat()
                result[path] = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        return result

    collector_directory = _IntegrityPath(_integrity_sys.argv[0]).resolve().parent
    output_options = {
        "-o": False, "--out": False, "--output": False,
        "--output-dir": True, "--output-directory": True,
        "--destination": True, "--dest": True,
    }
    selected = None
    for index, argument in enumerate(arguments):
        option, separator, value = argument.partition("=")
        if option in output_options:
            if separator:
                selected = (value, output_options[option])
            elif index + 1 < len(arguments) and not arguments[index + 1].startswith("-"):
                selected = (arguments[index + 1], output_options[option])
    if selected is None:
        configured = next((
            value for name, value in _integrity_os.environ.items()
            if name.startswith("CUSTOS_") and "OUTPUT" in name and value.strip()
        ), None)
        if configured:
            selected = (configured, False)
    if selected is None or not selected[0].strip():
        output_root = default_output_directory
    else:
        value, is_directory = selected
        output_root = _IntegrityPath(
            _integrity_os.path.expandvars(
                _integrity_os.path.expanduser(value.strip().strip("\"'"))
            )
        )
        if not output_root.is_absolute():
            output_root = _IntegrityPath.cwd() / output_root
        if not is_directory and output_root.suffix and not output_root.is_dir():
            output_root = output_root.parent
        output_root = output_root.resolve()

    if launcher_output_directory is not None:
        output_root = launcher_output_directory

    before = snapshot(output_root)
    started_at = utc_now()
    original_input = builtins.input

    def tracked_input(prompt=""):
        nonlocal output_root, before, launcher_output_response
        is_output_prompt = any(
            word in prompt.casefold() for word in ("output", "destination", "save")
        )
        if is_output_prompt and launcher_output_response is not None:
            response = launcher_output_response
            launcher_output_response = None
        elif is_output_prompt and not _integrity_sys.stdin.isatty():
            response = str(default_output_directory)
        else:
            response = original_input(prompt)
            if is_output_prompt and not response.strip():
                response = str(default_output_directory)
        if is_output_prompt:
            value = response.strip().strip("\"'")
            if value:
                output_root = _IntegrityPath(
                    _integrity_os.path.expandvars(
                        _integrity_os.path.expanduser(value)
                    )
                )
                if not output_root.is_absolute():
                    output_root = _IntegrityPath.cwd() / output_root
                output_root = output_root.resolve()
                before = snapshot(output_root)
        return response

    result = 0
    failure = None
    builtins.input = tracked_input
    try:
        result = main()
    except BaseException as error:
        failure = error
        result = error.code if isinstance(error, SystemExit) and isinstance(error.code, int) else 1
    finally:
        builtins.input = original_input

    ended_at = utc_now()
    artifact_id = collector_directory.name.split(" ", 1)[0]
    artifact_display_name = collector_directory.name.split(" - ", 1)[1]
    run_timestamp = _integrity_datetime.datetime.now(
        _integrity_datetime.timezone.utc
    ).strftime("%Y%m%dT%H%M%S.%fZ")
    manifest_path = output_root / f"{artifact_display_name}_Hash & Timestamp Report.json"
    outputs = []
    verification_errors = 0
    for path, metadata in snapshot(output_root).items():
        if path == manifest_path or before.get(path) == metadata:
            continue
        try:
            info = path.stat()
            current = (info.st_size, info.st_mtime_ns, info.st_ctime_ns)
            if current != metadata:
                raise RuntimeError(f"Output changed before SHA-256 calculation: {path}")
            digest = _integrity_hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(chunk)
            info = path.stat()
            if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != current:
                raise RuntimeError(f"Output changed during SHA-256 calculation: {path}")
        except (OSError, RuntimeError) as error:
            verification_errors += 1
            print(f"SHA-256 verification failed for {path}: {error}", file=_integrity_sys.stderr)
            outputs.append({
                "path": path.relative_to(output_root).as_posix(),
                "size_bytes": metadata[0],
                "sha256": None,
                "verification_status": "failed",
                "error": str(error),
            })
            continue
        outputs.append({
            "path": path.relative_to(output_root).as_posix(),
            "size_bytes": metadata[0],
            "sha256": digest.hexdigest(),
            "verification_status": "verified",
        })
    outputs.sort(key=lambda item: item["path"].casefold())
    verification_status = "failed" if verification_errors else "verified" if outputs else "not_run"
    if verification_errors and result == 0:
        result = 1
    report = {
        "artifact_id": artifact_id,
        "collector": _IntegrityPath(_integrity_sys.argv[0]).name,
        "hash_algorithm": "SHA-256",
        "verification_status": verification_status,
        "verification_method": "File size, modification time, and creation time remained unchanged during SHA-256 calculation.",
        "collection_started_at_utc": started_at,
        "collection_ended_at_utc": ended_at,
        "collection_status": "partial" if result == 1 else "completed" if result == 0 else "failed",
        "collection_exit_code": result,
        "output_directory": str(output_root),
        "outputs": outputs,
    }
    if failure is not None and not isinstance(failure, SystemExit):
        report["error"] = {"type": type(failure).__name__, "message": str(failure)}

    if not output_root.is_dir() and result != 0:
        output_root = default_output_directory
        output_root.mkdir(parents=True, exist_ok=True)
        manifest_path = output_root / manifest_path.name
        report["output_directory"] = str(output_root)
        report["outputs"] = []
    else:
        output_root.mkdir(parents=True, exist_ok=True)
    temporary_path = manifest_path.with_name(
        f".{manifest_path.name}.{_integrity_secrets.token_hex(4)}.tmp"
    )
    report = _canonical_integrity_report(report)
    result = report["collection_exit_code"]
    try:
        with temporary_path.open("x", encoding="utf-8", newline="\n") as stream:
            _integrity_json.dump(report, stream, indent=2, ensure_ascii=False)
            stream.write("\n")
            stream.flush()
            _integrity_os.fsync(stream.fileno())
        _integrity_os.replace(temporary_path, manifest_path)
    finally:
        temporary_path.unlink(missing_ok=True)
    if failure is not None:
        raise failure.with_traceback(failure.__traceback__)
    return result


if __name__ == "__main__":
    raise SystemExit(_run_with_integrity_manifest(main))
