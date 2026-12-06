"""Read-only Windows audit-policy and event-channel configuration collector."""

from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import getpass
import json
import os
import platform
import struct
import sys
import uuid
import winreg
from ctypes import wintypes
from pathlib import Path
from typing import Any, Callable


ARTIFACT_ID = "A87"
DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "Audit and Event-Log Configuration_Output"
JSON_NAME = "audit_event_log_configuration.json"
TEXT_NAME = "audit_event_log_configuration_readable.txt"
AUDIT_DOCS = {
    "AuditEnumerateCategories": "https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditenumeratecategories",
    "AuditEnumerateSubCategories": "https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditenumeratesubcategories",
    "AuditQuerySystemPolicy": "https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditquerysystempolicy",
    "AUDIT_POLICY_INFORMATION": "https://learn.microsoft.com/windows/win32/api/ntsecapi/ns-ntsecapi-audit_policy_information",
    "AuditFree": "https://learn.microsoft.com/windows/win32/api/ntsecapi/nf-ntsecapi-auditfree",
}
EVENT_DOCS = {
    "EVT_CHANNEL_CONFIG_PROPERTY_ID": "https://learn.microsoft.com/windows/win32/api/winevt/ne-winevt-evt_channel_config_property_id",
    "EvtGetChannelConfigProperty": "https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtgetchannelconfigproperty",
    "EvtOpenChannelEnum": "https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtopenchannelenum",
    "EvtNextChannelPath": "https://learn.microsoft.com/windows/win32/api/winevt/nf-winevt-evtnextchannelpath",
    "EVT_VARIANT": "https://learn.microsoft.com/windows/win32/api/winevt/ns-winevt-evt_variant",
    "EVT_VARIANT_TYPE": "https://learn.microsoft.com/windows/win32/api/winevt/ne-winevt-evt_variant_type",
}

ERROR_NAMES = {
    2: "ERROR_FILE_NOT_FOUND",
    5: "ERROR_ACCESS_DENIED",
    50: "ERROR_NOT_SUPPORTED",
    87: "ERROR_INVALID_PARAMETER",
    122: "ERROR_INSUFFICIENT_BUFFER",
    259: "ERROR_NO_MORE_ITEMS",
    15007: "ERROR_EVT_CHANNEL_NOT_FOUND",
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


def _local_time() -> tuple[str, str]:
    value = dt.datetime.now().astimezone()
    return value.isoformat(timespec="microseconds"), value.tzname() or "unknown"


def _utc_time() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def _observation_time() -> dict[str, str]:
    local, _ = _local_time()
    return {"utc": _utc_time(), "local": local}


def _windows_error(code: int) -> dict[str, Any]:
    try:
        message = ctypes.FormatError(code).strip()
    except (OSError, ValueError):
        message = None
    return {
        "code": code,
        "hex": f"0x{code:08X}",
        "name": ERROR_NAMES.get(code),
        "message": message,
    }


def _json_safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            return repr(value)
        return value
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return str(value)


class GUID(ctypes.Structure):
    _fields_ = [
        ("Data1", wintypes.DWORD),
        ("Data2", wintypes.WORD),
        ("Data3", wintypes.WORD),
        ("Data4", ctypes.c_ubyte * 8),
    ]

    @classmethod
    def from_uuid(cls, value: uuid.UUID) -> "GUID":
        data1, data2, data3 = struct.unpack("<IHH", value.bytes_le[:8])
        result = cls()
        result.Data1 = data1
        result.Data2 = data2
        result.Data3 = data3
        result.Data4[:] = value.bytes_le[8:]
        return result

    def to_uuid(self) -> uuid.UUID:
        raw = struct.pack("<IHH", self.Data1, self.Data2, self.Data3) + bytes(self.Data4)
        return uuid.UUID(bytes_le=raw)

    def __str__(self) -> str:
        return str(self.to_uuid())


class AUDIT_POLICY_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AuditSubCategoryGuid", GUID),
        ("AuditingInformation", wintypes.DWORD),
        ("AuditCategoryGuid", GUID),
    ]


class _EVT_VALUE(ctypes.Union):
    _fields_ = [
        ("BooleanVal", wintypes.BOOL),
        ("SByteVal", ctypes.c_int8),
        ("Int16Val", ctypes.c_int16),
        ("Int32Val", ctypes.c_int32),
        ("Int64Val", ctypes.c_int64),
        ("ByteVal", ctypes.c_uint8),
        ("UInt16Val", ctypes.c_uint16),
        ("UInt32Val", ctypes.c_uint32),
        ("UInt64Val", ctypes.c_uint64),
        ("SingleVal", ctypes.c_float),
        ("DoubleVal", ctypes.c_double),
        ("FileTimeVal", ctypes.c_uint64),
        ("SysTimeVal", ctypes.c_void_p),
        ("GuidVal", ctypes.c_void_p),
        ("StringVal", ctypes.c_void_p),
        ("AnsiStringVal", ctypes.c_void_p),
        ("BinaryVal", ctypes.c_void_p),
        ("SidVal", ctypes.c_void_p),
        ("SizeTVal", ctypes.c_size_t),
        ("BooleanArr", ctypes.c_void_p),
        ("SByteArr", ctypes.c_void_p),
        ("Int16Arr", ctypes.c_void_p),
        ("Int32Arr", ctypes.c_void_p),
        ("Int64Arr", ctypes.c_void_p),
        ("ByteArr", ctypes.c_void_p),
        ("UInt16Arr", ctypes.c_void_p),
        ("UInt32Arr", ctypes.c_void_p),
        ("UInt64Arr", ctypes.c_void_p),
        ("SingleArr", ctypes.c_void_p),
        ("DoubleArr", ctypes.c_void_p),
        ("FileTimeArr", ctypes.c_void_p),
        ("SysTimeArr", ctypes.c_void_p),
        ("GuidArr", ctypes.c_void_p),
        ("StringArr", ctypes.c_void_p),
        ("AnsiStringArr", ctypes.c_void_p),
        ("SidArr", ctypes.c_void_p),
        ("SizeTArr", ctypes.c_void_p),
        ("EvtHandleVal", ctypes.c_void_p),
        ("XmlVal", ctypes.c_void_p),
        ("XmlValArr", ctypes.c_void_p),
    ]


class EVT_VARIANT(ctypes.Structure):
    _anonymous_ = ("value",)
    _fields_ = [("value", _EVT_VALUE), ("Count", wintypes.DWORD), ("Type", wintypes.DWORD)]


EVT_VARIANT_TYPES = {
    0: "Null",
    1: "String",
    2: "AnsiString",
    3: "SByte",
    4: "Byte",
    5: "Int16",
    6: "UInt16",
    7: "Int32",
    8: "UInt32",
    9: "Int64",
    10: "UInt64",
    11: "Single",
    12: "Double",
    13: "Boolean",
    14: "Binary",
    15: "Guid",
    16: "SizeT",
    17: "FileTime",
    18: "SysTime",
    19: "Sid",
    20: "HexInt32",
    21: "HexInt64",
    32: "EvtHandle",
    35: "EvtXml",
}

CHANNEL_PROPERTIES = {
    0: ("enabled", "Boolean"),
    1: ("isolation", "UInt32"),
    2: ("channel_type", "UInt32"),
    3: ("owning_publisher", "String"),
    4: ("classic_event_log", "Boolean"),
    5: ("access", "String"),
    6: ("retention", "Boolean"),
    7: ("auto_backup", "Boolean"),
    8: ("max_size_bytes", "UInt64"),
    9: ("log_file_path", "String"),
    10: ("publishing_level", "UInt32"),
    11: ("publishing_keywords", "UInt64"),
    12: ("publishing_control_guid", "Guid"),
    13: ("publishing_buffer_size", "UInt32"),
    14: ("publishing_min_buffers", "UInt32"),
    15: ("publishing_max_buffers", "UInt32"),
    16: ("publishing_latency", "UInt32"),
    17: ("publishing_clock_type", "UInt32"),
    18: ("publishing_sid_type", "UInt32"),
    19: ("publisher_list", "String[]"),
    20: ("publishing_file_max", "UInt32"),
}
CHANNEL_TYPES = {0: "Admin", 1: "Operational", 2: "Analytic", 3: "Debug"}
ISOLATION_TYPES = {0: "Application", 1: "System", 2: "Custom"}
AUDIT_FLAGS = {
    0: ("no_auditing", False, False),
    1: ("success_only", True, False),
    2: ("failure_only", False, True),
    3: ("success_and_failure", True, True),
    4: ("no_auditing", False, False),
}


class WindowsNative:
    """Small ctypes wrapper; methods return copied Python values, never native buffers."""

    def __init__(self) -> None:
        if os.name != "nt":
            raise OSError("A87 native providers require Windows.")
        self.advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        self.wevt = ctypes.WinDLL("wevtapi", use_last_error=True)
        self.netapi = ctypes.WinDLL("netapi32", use_last_error=True)
        self._configure_signatures()

    def _configure_signatures(self) -> None:
        self.advapi.AuditFree.argtypes = [ctypes.c_void_p]
        self.advapi.AuditFree.restype = None
        self.advapi.AuditEnumerateCategories.argtypes = [
            ctypes.POINTER(ctypes.POINTER(GUID)),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.advapi.AuditEnumerateCategories.restype = ctypes.c_ubyte
        self.advapi.AuditEnumerateSubCategories.argtypes = [
            ctypes.POINTER(GUID),
            ctypes.c_ubyte,
            ctypes.POINTER(ctypes.POINTER(GUID)),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.advapi.AuditEnumerateSubCategories.restype = ctypes.c_ubyte
        for name in ("AuditLookupCategoryNameW", "AuditLookupSubCategoryNameW"):
            function = getattr(self.advapi, name)
            function.argtypes = [ctypes.POINTER(GUID), ctypes.POINTER(ctypes.c_void_p)]
            function.restype = ctypes.c_ubyte
        self.advapi.AuditQuerySystemPolicy.argtypes = [
            ctypes.POINTER(GUID),
            wintypes.DWORD,
            ctypes.POINTER(ctypes.POINTER(AUDIT_POLICY_INFORMATION)),
        ]
        self.advapi.AuditQuerySystemPolicy.restype = ctypes.c_ubyte

        self.wevt.EvtOpenChannelEnum.argtypes = [ctypes.c_void_p, wintypes.DWORD]
        self.wevt.EvtOpenChannelEnum.restype = ctypes.c_void_p
        self.wevt.EvtNextChannelPath.argtypes = [
            ctypes.c_void_p,
            wintypes.DWORD,
            ctypes.c_wchar_p,
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.wevt.EvtNextChannelPath.restype = wintypes.BOOL
        self.wevt.EvtOpenChannelConfig.argtypes = [
            ctypes.c_void_p,
            ctypes.c_wchar_p,
            wintypes.DWORD,
        ]
        self.wevt.EvtOpenChannelConfig.restype = ctypes.c_void_p
        self.wevt.EvtGetChannelConfigProperty.argtypes = [
            ctypes.c_void_p,
            ctypes.c_int,
            wintypes.DWORD,
            wintypes.DWORD,
            ctypes.POINTER(EVT_VARIANT),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.wevt.EvtGetChannelConfigProperty.restype = wintypes.BOOL
        self.wevt.EvtClose.argtypes = [ctypes.c_void_p]
        self.wevt.EvtClose.restype = wintypes.BOOL
        self.netapi.NetGetJoinInformation.argtypes = [
            ctypes.c_wchar_p,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(wintypes.DWORD),
        ]
        self.netapi.NetGetJoinInformation.restype = wintypes.DWORD
        self.netapi.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        self.netapi.NetApiBufferFree.restype = wintypes.DWORD

    def _audit_array(self, function_name: str, *args: Any) -> list[str]:
        values = ctypes.POINTER(GUID)()
        count = wintypes.DWORD()
        function = getattr(self.advapi, function_name)
        if function_name == "AuditEnumerateCategories":
            ok = function(ctypes.byref(values), ctypes.byref(count))
        else:
            ok = function(args[0], args[1], ctypes.byref(values), ctypes.byref(count))
        if not ok:
            code = ctypes.get_last_error()
            if values:
                self.advapi.AuditFree(ctypes.cast(values, ctypes.c_void_p))
            raise OSError(code, function_name)
        try:
            return [str(values[index]) for index in range(count.value)]
        finally:
            if values:
                self.advapi.AuditFree(ctypes.cast(values, ctypes.c_void_p))

    def enumerate_categories(self) -> list[str]:
        return self._audit_array("AuditEnumerateCategories")

    def enumerate_subcategories(self, category_guid: str) -> list[str]:
        guid = GUID.from_uuid(uuid.UUID(category_guid))
        return self._audit_array(
            "AuditEnumerateSubCategories", ctypes.byref(guid), False
        )

    def lookup_audit_name(self, guid_text: str, subcategory: bool) -> str:
        guid = GUID.from_uuid(uuid.UUID(guid_text))
        pointer = ctypes.c_void_p()
        function_name = (
            "AuditLookupSubCategoryNameW" if subcategory else "AuditLookupCategoryNameW"
        )
        function = getattr(self.advapi, function_name)
        if not function(ctypes.byref(guid), ctypes.byref(pointer)):
            code = ctypes.get_last_error()
            if pointer.value:
                self.advapi.AuditFree(pointer)
            raise OSError(code, function_name)
        try:
            return ctypes.wstring_at(pointer.value)
        finally:
            self.advapi.AuditFree(pointer)

    def query_audit_policy(self, subcategory_guid: str) -> dict[str, Any]:
        guid = GUID.from_uuid(uuid.UUID(subcategory_guid))
        policy = ctypes.POINTER(AUDIT_POLICY_INFORMATION)()
        if not self.advapi.AuditQuerySystemPolicy(
            ctypes.byref(guid), 1, ctypes.byref(policy)
        ):
            code = ctypes.get_last_error()
            if policy:
                self.advapi.AuditFree(ctypes.cast(policy, ctypes.c_void_p))
            raise OSError(code, "AuditQuerySystemPolicy")
        try:
            item = policy[0]
            return {
                "subcategory_guid": str(item.AuditSubCategoryGuid),
                "category_guid": str(item.AuditCategoryGuid),
                "auditing_information": int(item.AuditingInformation),
            }
        finally:
            self.advapi.AuditFree(ctypes.cast(policy, ctypes.c_void_p))

    def enumerate_channels(self) -> tuple[list[str], bool, list[dict[str, Any]]]:
        handle = self.wevt.EvtOpenChannelEnum(None, 0)
        if not handle:
            return [], False, [_windows_error(ctypes.get_last_error())]
        paths: list[str] = []
        errors: list[dict[str, Any]] = []
        complete = False
        try:
            while True:
                used = wintypes.DWORD()
                ok = self.wevt.EvtNextChannelPath(handle, 0, None, ctypes.byref(used))
                code = ctypes.get_last_error()
                if ok:
                    errors.append(
                        {
                            "code": None,
                            "message": "EvtNextChannelPath returned success for a zero-size probe.",
                        }
                    )
                    break
                if code == 259:
                    complete = True
                    break
                if code != 122 or used.value <= 0:
                    errors.append(_windows_error(code))
                    break
                buffer = ctypes.create_unicode_buffer(used.value)
                if not self.wevt.EvtNextChannelPath(
                    handle, used.value, buffer, ctypes.byref(used)
                ):
                    code = ctypes.get_last_error()
                    if code == 259:
                        complete = True
                    else:
                        errors.append(_windows_error(code))
                    break
                paths.append(buffer.value)
        finally:
            if not self.wevt.EvtClose(handle):
                errors.append(
                    {
                        "provider": "EvtClose channel enumerator",
                        **_windows_error(ctypes.get_last_error()),
                    }
                )
                complete = False
        return paths, complete, errors

    def open_channel(self, channel_name: str) -> int:
        handle = self.wevt.EvtOpenChannelConfig(None, channel_name, 0)
        if not handle:
            raise OSError(ctypes.get_last_error(), "EvtOpenChannelConfig")
        return int(handle)

    def close_channel(self, handle: int) -> None:
        if not self.wevt.EvtClose(ctypes.c_void_p(handle)):
            raise OSError(ctypes.get_last_error(), "EvtClose(channel configuration)")

    @staticmethod
    def _decode_string(pointer: int | None) -> str | None:
        return ctypes.wstring_at(pointer) if pointer else None

    def _decode_variant_value(self, variant: EVT_VARIANT, base_type: int, is_array: bool) -> Any:
        if base_type == 0:
            return None
        if is_array:
            if base_type != 1:
                return {"unsupported_array_element_type": EVT_VARIANT_TYPES.get(base_type)}
            if variant.Count == 0:
                return []
            pointer = ctypes.cast(variant.StringArr, ctypes.POINTER(ctypes.c_void_p))
            return [self._decode_string(pointer[index]) for index in range(variant.Count)]
        values: dict[int, Callable[[], Any]] = {
            1: lambda: self._decode_string(variant.StringVal),
            2: lambda: ctypes.string_at(variant.AnsiStringVal).decode(
                "mbcs", errors="replace"
            )
            if variant.AnsiStringVal
            else None,
            3: lambda: int(variant.SByteVal),
            4: lambda: int(variant.ByteVal),
            5: lambda: int(variant.Int16Val),
            6: lambda: int(variant.UInt16Val),
            7: lambda: int(variant.Int32Val),
            8: lambda: int(variant.UInt32Val),
            9: lambda: int(variant.Int64Val),
            10: lambda: int(variant.UInt64Val),
            11: lambda: float(variant.SingleVal),
            12: lambda: float(variant.DoubleVal),
            13: lambda: int(variant.BooleanVal),
            14: lambda: ctypes.string_at(variant.BinaryVal, variant.Count).hex()
            if variant.BinaryVal
            else "",
            15: lambda: str(ctypes.cast(variant.GuidVal, ctypes.POINTER(GUID)).contents),
            16: lambda: int(variant.SizeTVal),
            17: lambda: int(variant.FileTimeVal),
            20: lambda: int(variant.UInt32Val),
            21: lambda: int(variant.UInt64Val),
            35: lambda: self._decode_string(variant.XmlVal),
        }
        if base_type == 19:
            return {"sid_pointer_value_not_exported": True}
        decoder = values.get(base_type)
        if decoder is None:
            return {"unsupported_variant_type": EVT_VARIANT_TYPES.get(base_type)}
        return decoder()

    def get_channel_property(self, handle: int, property_id: int) -> dict[str, Any]:
        used = wintypes.DWORD()
        ok = self.wevt.EvtGetChannelConfigProperty(
            ctypes.c_void_p(handle),
            property_id,
            0,
            0,
            None,
            ctypes.byref(used),
        )
        code = ctypes.get_last_error()
        if ok:
            raise OSError(13, "EvtGetChannelConfigProperty unexpectedly succeeded with a zero-size buffer.")
        if code != 122:
            raise OSError(code, "EvtGetChannelConfigProperty")
        if used.value < ctypes.sizeof(EVT_VARIANT):
            raise OSError(13, "EvtGetChannelConfigProperty returned an invalid buffer size.")
        for _ in range(3):
            storage = ctypes.create_string_buffer(used.value)
            buffer = ctypes.cast(storage, ctypes.POINTER(EVT_VARIANT))
            if self.wevt.EvtGetChannelConfigProperty(
                ctypes.c_void_p(handle),
                property_id,
                0,
                used.value,
                buffer,
                ctypes.byref(used),
            ):
                variant = buffer.contents
                type_value = int(variant.Type)
                base_type = type_value & 0x7F
                is_array = bool(type_value & 0x80)
                value = self._decode_variant_value(variant, base_type, is_array)
                return {
                    "variant_type": (
                        EVT_VARIANT_TYPES.get(base_type, f"Unknown({base_type})") + "[]"
                        if is_array
                        else EVT_VARIANT_TYPES.get(base_type, f"Unknown({base_type})")
                    ),
                    "variant_type_value": type_value,
                    "is_array": is_array,
                    "count": int(variant.Count),
                    "value": value,
                }
            code = ctypes.get_last_error()
            if code != 122 or used.value <= ctypes.sizeof(EVT_VARIANT):
                raise OSError(code, "EvtGetChannelConfigProperty")
        raise OSError(122, "EvtGetChannelConfigProperty buffer size kept changing.")

    def join_information(self) -> dict[str, Any]:
        name = ctypes.c_void_p()
        status = wintypes.DWORD()
        code = self.netapi.NetGetJoinInformation(None, ctypes.byref(name), ctypes.byref(status))
        if code != 0:
            raise OSError(code, "NetGetJoinInformation")
        try:
            domain_name = self._decode_string(name.value)
            return {
                "join_status": int(status.value),
                "join_status_name": {
                    0: "unknown",
                    1: "unjoined",
                    2: "workgroup",
                    3: "domain",
                }.get(int(status.value), "unrecognized"),
                "domain_joined": status.value == 3,
                "domain_or_workgroup_name": domain_name,
            }
        finally:
            if name.value:
                self.netapi.NetApiBufferFree(name)


def _error_record(error: BaseException, provider: str) -> dict[str, Any]:
    if isinstance(error, OSError) and error.errno is not None:
        details = _windows_error(int(error.errno))
    else:
        details = {"code": None, "hex": None, "name": None, "message": str(error)}
    return {"provider": provider, **details}


def _enum_flags(flags: int) -> dict[str, Any]:
    exact = AUDIT_FLAGS.get(flags)
    if exact is None:
        return {
            "state": "unknown_flags",
            "success_auditing": None,
            "failure_auditing": None,
            "unknown_bits": f"0x{flags:08X}",
        }
    return {
        "state": exact[0],
        "success_auditing": exact[1],
        "failure_auditing": exact[2],
        "unknown_bits": "0x00000000",
    }


def _capture_registry_setting() -> dict[str, Any]:
    key_path = r"SYSTEM\CurrentControlSet\Control\Lsa"
    value_name = "SCENoApplyLegacyAuditPolicy"
    result: dict[str, Any] = {
        "key_path": r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
        "value_name": value_name,
        "registry_view": "64-bit view requested",
        "status": None,
        "registry_type": None,
        "raw_value": None,
        "interpretation": None,
        "observation_time": _observation_time(),
    }
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            key_path,
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            value, value_type = winreg.QueryValueEx(key, value_name)
        result["registry_type"] = {
            winreg.REG_NONE: "REG_NONE",
            winreg.REG_SZ: "REG_SZ",
            winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
            winreg.REG_BINARY: "REG_BINARY",
            winreg.REG_DWORD: "REG_DWORD",
            winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
            winreg.REG_QWORD: "REG_QWORD",
        }.get(value_type, f"REG_TYPE_{value_type}")
        result["raw_value"] = _json_safe(value)
        result["status"] = "observed"
        if value_type == winreg.REG_DWORD and value in (0, 1):
            result["normalized_value"] = bool(value)
            result["interpretation"] = (
                "advanced_subcategories_override_basic_categories"
                if value == 1
                else "override_not_enabled_by_this_value"
            )
        else:
            result["normalized_value"] = None
            result["interpretation"] = "raw_value_preserved_unrecognized_type_or_value"
    except FileNotFoundError:
        result["status"] = "not_present"
        result["interpretation"] = "no explicit value found at the queried path"
    except OSError as error:
        result["status"] = "query_failed"
        result["error"] = _error_record(error, "Windows Registry")
    return result


def collect_audit_policy(native: Any) -> dict[str, Any]:
    started = _observation_time()
    categories: list[str] = []
    records: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    enumeration_complete = True
    try:
        categories = native.enumerate_categories()
    except (OSError, AttributeError, ValueError) as error:
        enumeration_complete = False
        errors.append(_error_record(error, "AuditEnumerateCategories"))
        ended = _observation_time()
        return {
            "provider": "Windows Audit Policy API",
            "method": "AuditEnumerateCategories + AuditEnumerateSubCategories + AuditQuerySystemPolicy",
            "requested_scope": "local system audit policy",
            "enumeration_complete": False,
            "categories_observed": 0,
            "subcategory_count": 0,
            "records": [],
            "errors": errors,
            "query_started": started,
            "query_ended": ended,
            "status": "failed",
        }
    category_names: dict[str, str | None] = {}
    for category_guid in categories:
        try:
            category_names[category_guid] = native.lookup_audit_name(category_guid, False)
        except (OSError, AttributeError, ValueError) as error:
            category_names[category_guid] = None
            errors.append(
                {**_error_record(error, "AuditLookupCategoryName"), "category_guid": category_guid}
            )
        try:
            subcategory_guids = native.enumerate_subcategories(category_guid)
        except (OSError, AttributeError, ValueError) as error:
            enumeration_complete = False
            errors.append(
                {
                    **_error_record(error, "AuditEnumerateSubCategories"),
                    "category_guid": category_guid,
                }
            )
            continue
        for subcategory_guid in subcategory_guids:
            observed = _observation_time()
            subcategory_name: str | None
            record_errors: list[dict[str, Any]] = []
            try:
                subcategory_name = native.lookup_audit_name(subcategory_guid, True)
            except (OSError, AttributeError, ValueError) as error:
                subcategory_name = None
                record_errors.append(_error_record(error, "AuditLookupSubCategoryName"))
            try:
                policy = native.query_audit_policy(subcategory_guid)
                flags = int(policy["auditing_information"])
                policy_status = "success"
                flag_values = _enum_flags(flags)
                policy_record = {
                    "status": policy_status,
                    "auditing_information": flags,
                    "auditing_information_hex": f"0x{flags:08X}",
                    "value_context": (
                        "AuditQuerySystemPolicy result interpreted as the observed "
                        "system policy, not as an AuditSetSystemPolicy input."
                    ),
                    "set_input_semantics": (
                        "POLICY_AUDIT_EVENT_UNCHANGED means leave policy unchanged when "
                        "supplied to AuditSetSystemPolicy; it is not the interpretation "
                        "of this successful query result."
                        if flags == 0
                        else None
                    ),
                    **flag_values,
                    "returned_subcategory_guid": policy.get("subcategory_guid"),
                    "returned_category_guid": policy.get("category_guid"),
                }
                if policy.get("subcategory_guid") not in (None, subcategory_guid):
                    record_errors.append(
                        {
                            "provider": "AuditQuerySystemPolicy",
                            "message": "Returned subcategory GUID did not match the requested GUID.",
                        }
                    )
                if policy.get("category_guid") not in (None, category_guid):
                    record_errors.append(
                        {
                            "provider": "AuditQuerySystemPolicy",
                            "message": "Returned category GUID did not match enumeration category.",
                        }
                    )
            except (OSError, AttributeError, ValueError, KeyError) as error:
                policy_status = "query_failed"
                policy_record = {
                    "status": policy_status,
                    "auditing_information": None,
                    "auditing_information_hex": None,
                    "value_context": "AuditQuerySystemPolicy result; query failed, so state is unavailable.",
                    "set_input_semantics": None,
                    "state": None,
                    "success_auditing": None,
                    "failure_auditing": None,
                    "unknown_bits": None,
                }
                record_errors.append(_error_record(error, "AuditQuerySystemPolicy"))
            records.append(
                {
                    "category_guid": category_guid,
                    "category_name": category_names.get(category_guid),
                    "subcategory_guid": subcategory_guid,
                    "subcategory_name": subcategory_name,
                    "provider": "AuditQuerySystemPolicy",
                    "observation_time": observed,
                    "policy": policy_record,
                    "errors": record_errors,
                }
            )
    ended = _observation_time()
    policy_complete = all(record["policy"]["status"] == "success" for record in records)
    names_complete = all(
        record["category_name"] is not None and record["subcategory_name"] is not None
        for record in records
    )
    complete = enumeration_complete and policy_complete and names_complete and not errors
    return {
        "provider": "Windows Audit Policy API",
        "method": "AuditEnumerateCategories + AuditEnumerateSubCategories + AuditQuerySystemPolicy",
        "requested_scope": "local system audit policy",
        "enumeration_complete": enumeration_complete,
        "policy_query_complete": policy_complete,
        "display_names_complete": names_complete,
        "categories_observed": len(categories),
        "subcategory_count": len(records),
        "records": records,
        "errors": errors,
        "query_started": started,
        "query_ended": ended,
        "status": "success" if complete else "partial",
    }


def _decode_channel_property(
    raw: dict[str, Any], property_id: int
) -> tuple[str, Any, Any, str | None]:
    name, expected_type = CHANNEL_PROPERTIES[property_id]
    actual_type = raw.get("variant_type")
    value = raw.get("value")
    if actual_type == "Null":
        return "null", None, None, None
    if actual_type != expected_type:
        return (
            "type_mismatch",
            value,
            None,
            f"Expected EVT_VARIANT {expected_type}; provider returned {actual_type}.",
        )
    if property_id == 1:
        return "success", value, ISOLATION_TYPES.get(value), (
            None if value in ISOLATION_TYPES else "Unknown isolation enum value; raw value retained."
        )
    if property_id == 2:
        return "success", value, CHANNEL_TYPES.get(value), (
            None if value in CHANNEL_TYPES else "Unknown channel type enum value; raw value retained."
        )
    if property_id == 19 and not raw.get("is_array"):
        return "type_mismatch", value, None, "Publisher list property was not returned as an array."
    if property_id in (0, 4, 6, 7):
        if value in (0, 1):
            return "success", value, bool(value), None
        return "type_mismatch", value, None, "Boolean EVT_VARIANT did not contain 0 or 1."
    if isinstance(value, dict) and "unsupported_" in next(iter(value), ""):
        return "unsupported_variant_representation", value, None, "Provider value could not be safely decoded."
    return "success", value, value, None


def _selected_channel_property_ids(channel_type: int | None) -> tuple[list[int], dict[int, str]]:
    common = list(range(10)) + [19, 20]
    publication = list(range(10, 19))
    if channel_type in (2, 3):
        return common + publication, {}
    if channel_type in (0, 1):
        return common, {item: "not_applicable_by_documented_channel_type" for item in publication}
    return common, {item: "not_queried_channel_type_unavailable" for item in publication}


def _collect_channel(native: Any, channel_name: str) -> dict[str, Any]:
    observation = _observation_time()
    properties: dict[str, Any] = {}
    errors: list[dict[str, Any]] = []
    channel_type: int | None = None
    try:
        handle = native.open_channel(channel_name)
    except (OSError, AttributeError, ValueError) as error:
        error_info = _error_record(error, "EvtOpenChannelConfig")
        error_code = error_info.get("code")
        return {
            "name": channel_name,
            "provider": "Windows Event Log API",
            "observation_time": observation,
            "configuration_open_status": (
                "access_denied" if error_code == 5
                else "channel_disappeared" if error_code == 15007
                else "failed"
            ),
            "properties": {},
            "errors": [error_info],
        }
    try:
        try:
            type_raw = native.get_channel_property(handle, 2)
            type_status, type_value, _, type_warning = _decode_channel_property(type_raw, 2)
            if type_status == "success" and isinstance(type_value, int):
                channel_type = type_value
            properties["channel_type"] = _property_record(2, type_raw, type_status, type_value, _, type_warning)
        except (OSError, AttributeError, ValueError) as error:
            properties["channel_type"] = _failed_property(2, error)
            errors.append(
                {**_error_record(error, "EvtGetChannelConfigProperty"), "property": "channel_type"}
            )
        selected, skipped = _selected_channel_property_ids(channel_type)
        for property_id, reason in skipped.items():
            name, expected = CHANNEL_PROPERTIES[property_id]
            properties[name] = {
                "property_id": property_id,
                "status": reason,
                "expected_variant_type": expected,
                "exact_integer_encoding": None,
                "raw_value": None,
                "value": None,
                "interpretation": None,
                "error": None,
            }
        for property_id in selected:
            name, _ = CHANNEL_PROPERTIES[property_id]
            if property_id == 2 and "channel_type" in properties:
                continue
            try:
                raw = native.get_channel_property(handle, property_id)
                status, raw_value, normalized, warning = _decode_channel_property(raw, property_id)
                properties[name] = _property_record(
                    property_id, raw, status, raw_value, normalized, warning
                )
                if status != "success" and status != "null":
                    errors.append(
                        {
                            "provider": "EvtGetChannelConfigProperty",
                            "property": name,
                            "message": warning or f"Property query yielded {status}.",
                        }
                    )
                elif warning:
                    errors.append(
                        {"provider": "EvtGetChannelConfigProperty", "property": name, "message": warning}
                    )
            except (OSError, AttributeError, ValueError) as error:
                properties[name] = _failed_property(property_id, error)
                errors.append(
                    {**_error_record(error, "EvtGetChannelConfigProperty"), "property": name}
                )
    finally:
        try:
            native.close_channel(handle)
        except (OSError, AttributeError, ValueError) as error:
            errors.append(_error_record(error, "EvtClose"))
    return {
        "name": channel_name,
        "provider": "Windows Event Log API",
        "observation_time": observation,
        "configuration_open_status": "success",
        "channel_type_code": channel_type,
        "channel_type_name": CHANNEL_TYPES.get(channel_type),
        "properties": properties,
        "errors": errors,
    }


def _property_record(
    property_id: int,
    raw: dict[str, Any],
    status: str,
    raw_value: Any,
    normalized: Any,
    warning: str | None,
) -> dict[str, Any]:
    name, expected = CHANNEL_PROPERTIES[property_id]
    exact_integer_encoding = None
    if expected == "UInt64" and status == "success":
        if isinstance(raw_value, int) and not isinstance(raw_value, bool):
            raw_value = str(raw_value)
            normalized = str(normalized) if isinstance(normalized, int) else normalized
            exact_integer_encoding = "base10_string"
    return {
        "property_id": property_id,
        "status": status,
        "expected_variant_type": expected,
        "exact_integer_encoding": exact_integer_encoding,
        "variant_type": raw.get("variant_type"),
        "variant_type_value": raw.get("variant_type_value"),
        "is_array": raw.get("is_array"),
        "count": raw.get("count"),
        "raw_value": _json_safe(raw_value),
        "value": _json_safe(normalized),
        "interpretation_warning": warning,
        "error": raw.get("query_error"),
    }


def _failed_property(property_id: int, error: BaseException) -> dict[str, Any]:
    name, expected = CHANNEL_PROPERTIES[property_id]
    details = _error_record(error, "EvtGetChannelConfigProperty")
    code = details.get("code")
    if code == 5:
        status = "access_denied"
    elif code == 15007:
        status = "channel_disappeared"
    elif code == 50:
        status = "unsupported"
    elif code == 87:
        status = "unsupported_or_invalid_property"
    else:
        status = "query_failed"
    return {
        "property_id": property_id,
        "status": status,
        "expected_variant_type": expected,
        "exact_integer_encoding": None,
        "variant_type": None,
        "variant_type_value": None,
        "is_array": None,
        "count": None,
        "raw_value": None,
        "value": None,
        "interpretation_warning": None,
        "error": details,
    }


def collect_event_channels(native: Any) -> dict[str, Any]:
    started = _observation_time()
    try:
        names, enumeration_complete, enumeration_errors = native.enumerate_channels()
    except (OSError, AttributeError, ValueError) as error:
        names, enumeration_complete = [], False
        enumeration_errors = [_error_record(error, "EvtOpenChannelEnum/EvtNextChannelPath")]
    records = [_collect_channel(native, name) for name in names]
    errors = list(enumeration_errors)
    for record in records:
        errors.extend(
            {"channel": record["name"], **error} for error in record["errors"]
        )
    configuration_complete = all(
        record["configuration_open_status"] == "success"
        and not record["errors"]
        and not any(
            prop["status"] in (
                "query_failed",
                "access_denied",
                "channel_disappeared",
                "unsupported",
                "unsupported_or_invalid_property",
                "type_mismatch",
                "unsupported_variant_representation",
            )
            for prop in record["properties"].values()
        )
        for record in records
    )
    complete = enumeration_complete and configuration_complete and not errors
    return {
        "provider": "Windows Event Log API",
        "method": "EvtOpenChannelEnum + EvtNextChannelPath + EvtOpenChannelConfig + EvtGetChannelConfigProperty",
        "requested_scope": "all locally registered event channels",
        "enumeration_complete": enumeration_complete,
        "configuration_complete": configuration_complete,
        "channel_count": len(records),
        "records": records,
        "errors": errors,
        "query_started": started,
        "query_ended": _observation_time(),
        "status": "success" if complete else "partial",
    }


def _host_context(native: Any) -> dict[str, Any]:
    local, _ = _local_time()
    context: dict[str, Any] = {
        "computer_name": platform.node(),
        "execution_account": getpass.getuser(),
        "windows_version": platform.version(),
        "windows_release": platform.release(),
        "architecture": platform.machine(),
        "collector_process_bits": struct.calcsize("P") * 8,
        "time_zone_identifier": _read_timezone_identifier(),
        "local_observation_time": local,
        "elevated": None,
        "domain_join": {"status": "unavailable", "error": None},
    }
    try:
        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        shell32.IsUserAnAdmin.argtypes = []
        shell32.IsUserAnAdmin.restype = wintypes.BOOL
        context["elevated"] = bool(shell32.IsUserAnAdmin())
    except (OSError, AttributeError):
        context["elevated"] = None
    try:
        context["domain_join"] = {"status": "success", **native.join_information()}
    except (OSError, AttributeError, ValueError) as error:
        context["domain_join"] = {
            "status": "query_failed",
            "error": _error_record(error, "NetGetJoinInformation"),
        }
    return context


def _read_timezone_identifier() -> str | None:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            value, value_type = winreg.QueryValueEx(key, "TimeZoneKeyName")
        return value if value_type == winreg.REG_SZ and isinstance(value, str) else None
    except OSError:
        return None


def _partial_explanation(
    audit: dict[str, Any],
    channels: dict[str, Any],
    registry: dict[str, Any],
) -> str | None:
    causes: list[str] = []

    def error_text(errors: list[Any]) -> str:
        messages = []
        for error in errors:
            if isinstance(error, dict):
                provider = error.get("provider")
                code = error.get("code")
                message = error.get("message") or error.get("name") or "query failed"
                prefix = str(provider) if provider else ""
                if code is not None:
                    prefix = f"{prefix} (Windows error {code})".strip()
                messages.append(f"{prefix}: {message}" if prefix else str(message))
            else:
                messages.append(str(error))
        return "; ".join(messages)

    for record in audit.get("records", []):
        policy = record.get("policy") or {}
        if policy.get("status") != "success" or record.get("errors"):
            label = record.get("subcategory_name") or record.get("subcategory_guid") or "unknown subcategory"
            cause = f"audit-policy subcategory {label!r}"
            if policy.get("status") != "success":
                cause += f" policy field status {policy.get('status')}"
            details = error_text(record.get("errors", []))
            causes.append(f"{cause}: {details}" if details else cause)
    if audit.get("status") != "success" and not causes:
        detail = error_text(audit.get("errors", []))
        causes.append(f"audit-policy section status {audit.get('status')}" + (f": {detail}" if detail else ""))

    for record in channels.get("records", []):
        channel = record.get("name") or "unknown channel"
        if record.get("configuration_open_status") != "success":
            details = error_text(record.get("errors", []))
            causes.append(
                f"event channel {channel!r} configuration field status "
                f"{record.get('configuration_open_status')}"
                + (f": {details}" if details else "")
            )
            continue
        for name, prop in (record.get("properties") or {}).items():
            if prop.get("status") not in {"success", "not_queried_channel_type_unavailable"}:
                detail = error_text([prop.get("error")]) if prop.get("error") else ""
                causes.append(
                    f"event channel {channel!r} field {name!r} status {prop.get('status')}"
                    + (f": {detail}" if detail else "")
                )
        if record.get("errors"):
            causes.append(f"event channel {channel!r}: {error_text(record['errors'])}")
    if channels.get("status") != "success" and not channels.get("enumeration_complete"):
        detail = error_text(channels.get("errors", []))
        if detail and not causes:
            causes.append(f"event-channel enumeration incomplete: {detail}")

    if registry.get("status") == "query_failed":
        detail = error_text([registry.get("error")]) if registry.get("error") else ""
        causes.append("advanced-audit-policy registry setting query failed" + (f": {detail}" if detail else ""))
    if not causes:
        causes.append("one or more collection sections reported PARTIAL without a field-level error detail")
    return "; ".join(causes)


def collect_dataset(native: Any | None = None) -> dict[str, Any]:
    collection_start_local, _ = _local_time()
    collection_start_utc = _utc_time()
    provider_errors: list[dict[str, Any]] = []
    try:
        provider = native or WindowsNative()
        provider_status = "available"
    except (OSError, AttributeError) as error:
        provider = None
        provider_status = "unavailable"
        provider_errors.append(_error_record(error, "Windows native APIs"))
    if provider is None:
        audit = {
            "provider": "Windows Audit Policy API",
            "status": "failed",
            "method": "AuditEnumerateCategories + AuditEnumerateSubCategories + AuditQuerySystemPolicy",
            "requested_scope": "local system audit policy",
            "enumeration_complete": False,
            "policy_query_complete": False,
            "display_names_complete": False,
            "records": [],
            "errors": provider_errors,
            "categories_observed": 0,
            "subcategory_count": 0,
            "query_started": None,
            "query_ended": None,
        }
        channels = {
            "provider": "Windows Event Log API",
            "status": "failed",
            "method": "EvtOpenChannelEnum + EvtNextChannelPath + EvtOpenChannelConfig + EvtGetChannelConfigProperty",
            "requested_scope": "all locally registered event channels",
            "enumeration_complete": False,
            "configuration_complete": False,
            "records": [],
            "errors": provider_errors,
            "channel_count": 0,
            "query_started": None,
            "query_ended": None,
        }
        host = {
            "computer_name": platform.node(),
            "execution_account": getpass.getuser(),
            "windows_version": platform.version(),
            "windows_release": platform.release(),
            "architecture": platform.machine(),
            "collector_process_bits": struct.calcsize("P") * 8,
            "time_zone_identifier": _read_timezone_identifier(),
            "elevated": None,
            "domain_join": {"status": "unavailable"},
        }
    else:
        host = _host_context(provider)
        audit = collect_audit_policy(provider)
        channels = collect_event_channels(provider)
    registry = _capture_registry_setting()
    section_success = audit.get("status") != "failed" or channels.get("status") != "failed"
    statuses = (audit.get("status"), channels.get("status"))
    if not section_success:
        status = "failed"
    elif any(value != "success" for value in statuses) or registry["status"] == "query_failed":
        status = "partial"
    else:
        status = "success"
    partial_explanation = (
        _partial_explanation(audit, channels, registry)
        if status == "partial"
        else None
    )
    collection_end_local, _ = _local_time()
    return {
        "artifact_id": ARTIFACT_ID,
        "source_mode": "live local Windows audit-policy and event-channel configuration",
        "scope": "local machine only; configuration observations, not event records",
        "host_context": host,
        "collection_timestamps": {
            "start_utc": collection_start_utc,
            "start_local": collection_start_local,
            "end_utc": _utc_time(),
            "end_local": collection_end_local,
            "time_zone_identifier": host.get("time_zone_identifier"),
            "observation_note": "Sequential observations; not an atomic snapshot or change timestamp.",
        },
        "providers": {
            "native_api_status": provider_status,
            "audit_policy": audit.get("method"),
            "event_channels": channels.get("method"),
            "fallbacks_used": [],
        },
        "audit_policy": audit,
        "supporting_policy_observations": {
            "advanced_audit_policy_override": registry,
            "interpretation_limit": (
                "The registry value is supporting configuration only and does not by itself prove "
                "the effective policy source or originating Group Policy Object."
            ),
        },
        "event_channels": channels,
        "counts": {
            "audit_categories_observed": audit.get("categories_observed", 0),
            "audit_subcategories_observed": len(audit.get("records", [])),
            "event_channels_observed": len(channels.get("records", [])),
        },
        "enumeration_completeness": {
            "audit_policy": audit.get("enumeration_complete", False),
            "event_channels": channels.get("enumeration_complete", False),
            "audit_policy_queries": audit.get("policy_query_complete", False),
            "event_channel_configuration": channels.get("configuration_complete", False),
        },
        "overall_status": status,
        "partial_explanation": partial_explanation,
        "errors": provider_errors,
        "limitations": [
            "No event records or EVTX content are collected.",
            "System audit policy does not represent every per-user policy, domain policy definition, or historical policy state.",
            "Domain management may influence local observed policy; the originating GPO is not inferred.",
            "Enabled channels and audit settings do not prove that relevant events were generated or retained.",
            "Configuration queries occur sequentially and may change during collection.",
            "Configured log paths are not tested for existence or readability; event-log file contents are not opened.",
            "Unavailable, inaccessible, unsupported, null, and empty values remain distinct.",
        ],
        "output_paths": {},
    }


def _format_value(value: Any) -> str:
    if value is None:
        return "null (unavailable/not returned)"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    return str(value)


def _spaced_json(value: Any, level: int = 0, path: tuple[str, ...] = ()) -> str:
    padding = " " * level
    if isinstance(value, dict):
        if not value:
            return "{}"
        lines = ["{"]
        for index, (key, item) in enumerate(value.items()):
            rendered = _spaced_json(item, level + 2, path + (str(key),))
            comma = "," if index < len(value) - 1 else ""
            lines.append(f'{" " * (level + 2)}{json.dumps(str(key), ensure_ascii=False)}: {rendered}{comma}')
        lines.append(padding + "}")
        return "\n".join(lines)
    if isinstance(value, list):
        if not value:
            return "[]"
        spacer = "\n\n" if path in {
            ("audit_policy", "records"),
            ("event_channels", "records"),
        } else "\n"
        items = []
        for index, item in enumerate(value):
            rendered = _spaced_json(item, level + 2, path + (str(index),))
            if index < len(value) - 1:
                rendered += ","
            items.append(" " * (level + 2) + rendered)
        return "[\n" + spacer.join(items) + "\n" + padding + "]"
    return json.dumps(value, ensure_ascii=False, allow_nan=False)


def _readable_report(data: dict[str, Any]) -> str:
    lines = [
        "A87 — Audit and Event-Log Configuration",
        "=" * 58,
        f"Artifact: {data['artifact_id']}",
        f"Source mode: {data['source_mode']}",
        f"Overall status: {data['overall_status']}",
        f"Partial explanation: {_format_value(data.get('partial_explanation'))}",
        f"Scope: {data['scope']}",
        "",
        "Collection timestamps",
        "----------------------",
    ]
    for key, value in data["collection_timestamps"].items():
        lines.append(f"{key}: {_format_value(value)}")
    lines.extend(["", "Host and execution context", "---------------------------"])
    for key, value in data["host_context"].items():
        lines.append(f"{key}: {_format_value(value)}")
    lines.extend(["", "Audit-policy inventory", "----------------------"])
    audit = data["audit_policy"]
    lines.extend(
        [
            f"Provider: {audit.get('provider')}",
            f"Method: {audit.get('method')}",
            f"Status: {audit.get('status')}",
            f"Enumeration complete: {_format_value(audit.get('enumeration_complete'))}",
            f"Policy query complete: {_format_value(audit.get('policy_query_complete'))}",
            f"Categories observed: {audit.get('categories_observed', 0)}",
            f"Subcategories observed: {len(audit.get('records', []))}",
        ]
    )
    for index, record in enumerate(audit.get("records", []), 1):
        lines.extend(
            [
                "",
                f"Audit subcategory {index}: {record.get('subcategory_name') or '(display name unavailable)'}",
                f"  Category GUID: {record.get('category_guid')}",
                f"  Category name: {_format_value(record.get('category_name'))}",
                f"  Subcategory GUID: {record.get('subcategory_guid')}",
                f"  Provider: {record.get('provider')}",
                f"  Observation time: {_format_value(record.get('observation_time'))}",
                f"  Query status: {record.get('policy', {}).get('status')}",
            ]
        )
        for key, value in record.get("policy", {}).items():
            if key != "status":
                lines.append(f"  Policy.{key}: {_format_value(value)}")
        for error in record.get("errors", []):
            lines.append(f"  Error: {_format_value(error)}")
        lines.extend(["", "-" * 58])
    lines.extend(["", "Supporting policy observations", "-------------------------------"])
    for key, value in data["supporting_policy_observations"].items():
        lines.append(f"{key}: {_format_value(value)}")
    channels = data["event_channels"]
    lines.extend(
        [
            "",
            "Event-channel inventory",
            "-----------------------",
            f"Provider: {channels.get('provider')}",
            f"Method: {channels.get('method')}",
            f"Status: {channels.get('status')}",
            f"Enumeration complete: {_format_value(channels.get('enumeration_complete'))}",
            f"Configuration complete: {_format_value(channels.get('configuration_complete'))}",
            f"Channels observed: {len(channels.get('records', []))}",
        ]
    )
    for index, record in enumerate(channels.get("records", []), 1):
        lines.extend(
            [
                "",
                f"Event channel {index}: {record.get('name')}",
                f"  Provider: {record.get('provider')}",
                f"  Configuration status: {record.get('configuration_open_status')}",
                f"  Channel type code: {_format_value(record.get('channel_type_code'))}",
                f"  Channel type name: {_format_value(record.get('channel_type_name'))}",
                f"  Observation time: {_format_value(record.get('observation_time'))}",
            ]
        )
        for key, prop in record.get("properties", {}).items():
            lines.append(f"  {key}:")
            for field in (
                "property_id",
                "status",
                "expected_variant_type",
                "exact_integer_encoding",
                "variant_type",
                "variant_type_value",
                "is_array",
                "count",
                "raw_value",
                "value",
                "interpretation_warning",
                "error",
            ):
                if field in prop:
                    lines.append(f"    {field}: {_format_value(prop[field])}")
        for error in record.get("errors", []):
            lines.append(f"  Error: {_format_value(error)}")
        lines.extend(["", "-" * 58])
    lines.extend(["", "Counts", "------"])
    for key, value in data["counts"].items():
        lines.append(f"{key}: {value}")
    lines.extend(["", "Enumeration completeness", "------------------------"])
    for key, value in data["enumeration_completeness"].items():
        lines.append(f"{key}: {_format_value(value)}")
    lines.extend(["", "Limitations", "-----------"])
    lines.extend(f"- {item}" for item in data["limitations"])
    lines.extend(["", "Errors", "------"])
    lines.extend(f"- {_format_value(item)}" for item in data["errors"])
    if not data["errors"]:
        lines.append("- None reported at the overall provider-initialization level.")
    lines.extend(["", "Output paths", "------------"])
    for key, value in data["output_paths"].items():
        lines.append(f"{key}: {value}")
    return "\n".join(lines) + "\n"


def _choose_output_paths(output_dir: Path, overwrite: bool) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    if not output_dir.is_dir():
        raise NotADirectoryError(f"Output destination is not a directory: {output_dir}")
    first, second = output_dir / JSON_NAME, output_dir / TEXT_NAME
    if overwrite or (not first.exists() and not second.exists()):
        return first, second
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    suffix = 0
    while True:
        token = stamp if suffix == 0 else f"{stamp}_{suffix:02d}"
        candidate_json = output_dir / f"audit_event_log_configuration_{token}.json"
        candidate_text = output_dir / f"audit_event_log_configuration_readable_{token}.txt"
        if not candidate_json.exists() and not candidate_text.exists():
            return candidate_json, candidate_text
        suffix += 1


def _write_reports(data: dict[str, Any], json_path: Path, text_path: Path, overwrite: bool) -> None:
    temp_json = json_path.with_name(json_path.name + ".tmp")
    temp_text = text_path.with_name(text_path.name + ".tmp")
    created: list[Path] = []
    try:
        with open(temp_json, "x", encoding="utf-8", newline="\n") as stream:
            stream.write(_spaced_json(data) + "\n")
        created.append(temp_json)
        with open(temp_text, "x", encoding="utf-8", newline="\n") as stream:
            stream.write(_readable_report(data))
        created.append(temp_text)
        if overwrite:
            os.replace(temp_json, json_path)
            created.remove(temp_json)
            os.replace(temp_text, text_path)
            created.remove(temp_text)
        else:
            os.rename(temp_json, json_path)
            created.remove(temp_json)
            os.rename(temp_text, text_path)
            created.remove(temp_text)
    finally:
        for path in created:
            try:
                path.unlink()
            except FileNotFoundError:
                pass


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Collect local Windows audit-policy and event-channel configuration read-only."
    )
    parser.add_argument("--output-dir", type=Path, help="Destination folder (default: A87 artifact folder).")
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Explicitly replace the standard output pair; otherwise use timestamped names on collision.",
    )
    args = parser.parse_args(argv)
    output_dir = args.output_dir if args.output_dir is not None else DEFAULT_OUTPUT_DIR
    try:
        json_path, text_path = _choose_output_paths(output_dir, args.overwrite)
        data = collect_dataset()
        data["output_paths"] = {"json": str(json_path.resolve()), "readable_text": str(text_path.resolve())}
        _write_reports(data, json_path, text_path, args.overwrite)
    except (OSError, ValueError, TypeError) as error:
        print(f"A87 failed: {error}", file=sys.stderr)
        return 2
    print(f"A87 status: {data['overall_status']}")
    print(f"JSON: {json_path}")
    print(f"Readable report: {text_path}")
    return {"success": 0, "partial": 1, "failed": 2}.get(data["overall_status"], 2)


def _run_with_integrity_manifest(main):
    import builtins
    import datetime as _integrity_datetime
    import hashlib as _integrity_hashlib
    import json as _integrity_json
    import os as _integrity_os
    import re as _integrity_re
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
    artifact_name = _integrity_re.sub(r"[^a-z0-9]+", "_", collector_directory.name.split(" - ", 1)[1].lower()).strip("_")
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
        "A68": "--output-dir", "A75": "--output-dir",
        "A76": "--output-dir", "A77": "--output-dir",
        "A79": "--output-dir", "A81": "--output-dir",
        "A83": "--output-dir", "A84": "--output-dir",
        "A87": "--output-dir", "A90": "--output-dir",
        "A93": "--output-dir",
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
    manifest_path = output_root / f"{artifact_name}_Hash & Timestamp Report.json"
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
