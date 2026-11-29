"""Read-only inventory of local shares and execution-context network mappings."""

from __future__ import annotations

import argparse
import ctypes
import getpass
import json
import os
import socket
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ARTIFACT_ID = "A51"
EXIT_SUCCESS = 0
EXIT_PARTIAL = 1
EXIT_FAILURE = 2
NETSHARE_LEVEL = 502
PREFERRED_SHARE_BUFFER = 65536
MAX_SHARE_BUFFER = 16 * 1024 * 1024
WNET_BATCH_ENTRIES = 64
ERROR_MORE_DATA = 234
ERROR_NO_MORE_ITEMS = 259
ERROR_NOT_CONNECTED = 2250
NERR_BufTooSmall = 2123
STYPE_MASK = 0x000000FF
STYPE_SPECIAL = 0x80000000
STYPE_TEMPORARY = 0x40000000
MAX_PREFERRED_LENGTH = 0xFFFFFFFF

SHARE_BASE_TYPES = {
    0: "disk_tree",
    1: "print_queue",
    2: "device",
    3: "interprocess_communication",
}

LIMITATIONS = [
    "Hosted shares are enumerated only from the local computer. Remote-server share discovery is not performed.",
    "Connected and remembered mappings are limited to network resources visible to this process and its logon context.",
    "Elevated and non-elevated processes can see different drive mappings. No mappings returned does not prove that no user has mappings.",
    "The report is a live, non-atomic observation; shares and mappings may change during collection.",
    "No remote connection or reachability test is initiated, and no shared-directory contents are enumerated.",
    "Share security descriptors, when exposed, describe share-level security only and do not establish effective access without filesystem permissions and other policy.",
    "SMB share access entries describe share-level permissions only and are separate from NTFS filesystem permissions.",
    "Server-side SMB sessions and open files are limited to records visible to Get-SmbSession and Get-SmbOpenFile in this execution context.",
    "No credentials, passwords, hashes, or shared-file contents are collected.",
    "Get-SmbConnection records client server/share names, user names and negotiated dialects; it is separate from the server-side session/open-file inventory.",
    "CIM and net use observations remain separate from NetAPI/WNet; total_records counts observations, not unique shares. net use raw output is localized.",
]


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
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace(
        "+00:00", "Z"
    )


def utc_to_local(value: str) -> str | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone().isoformat(timespec="microseconds")
    except (ValueError, OverflowError):
        return None


def _error(
    exc: BaseException,
    *,
    operation: str,
    category: str | None = None,
    native_code: int | None = None,
) -> dict[str, Any]:
    error_category = category or "provider_failure"
    if category is None:
        winerror = getattr(exc, "winerror", None)
        args = getattr(exc, "args", ())
        if winerror is None and args and isinstance(args[0], int):
            winerror = args[0]
        if isinstance(exc, PermissionError) or winerror in (5, 65):
            error_category = "access_denied"
        elif winerror in (2, 3, 1168, 2250):
            error_category = "missing_or_not_connected"
        elif winerror in (1, 50, 87, 120):
            error_category = "unsupported"
        elif isinstance(exc, ImportError):
            error_category = "provider_unavailable"
        if native_code is None and isinstance(winerror, int):
            native_code = winerror
    result: dict[str, Any] = {
        "category": error_category,
        "operation": operation,
        "message": str(exc),
    }
    if native_code is not None:
        result["native_code"] = native_code
    return result


def execution_context() -> dict[str, Any]:
    account_name: str | None = None
    account_domain = os.environ.get("USERDOMAIN")
    account_source = "Windows GetUserNameW"
    is_elevated: bool | None = None
    session_id: int | None = None

    if sys.platform == "win32":
        try:
            advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
            get_user_name = advapi32.GetUserNameW
            get_user_name.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_uint32)]
            get_user_name.restype = ctypes.c_int
            size = ctypes.c_uint32(256)
            buffer = ctypes.create_unicode_buffer(size.value)
            if get_user_name(buffer, ctypes.byref(size)):
                account_name = buffer.value
            else:
                account_source += " (query failed)"
        except (AttributeError, OSError):
            account_source += " (query failed)"
        try:
            is_elevated = bool(ctypes.WinDLL("shell32").IsUserAnAdmin())
        except (AttributeError, OSError):
            is_elevated = None
        try:
            process_id = ctypes.WinDLL("kernel32").GetCurrentProcessId()
            session = ctypes.c_uint32()
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            if kernel32.ProcessIdToSessionId(process_id, ctypes.byref(session)):
                session_id = int(session.value)
        except (AttributeError, OSError):
            session_id = None
    else:
        try:
            account_name = getpass.getuser()
        except (OSError, KeyError):
            account_name = None
        account_source = "Python getpass.getuser (non-Windows test context)"

    return {
        "account_name": account_name,
        "account_domain": account_domain,
        "account_source": account_source,
        "is_elevated": is_elevated,
        "process_id": os.getpid(),
        "session_id": session_id,
        "logon_scope_note": (
            "Connected and remembered resources reflect this process execution context; "
            "other users and logon sessions are not queried."
        ),
    }


def machine_identity() -> dict[str, str | None]:
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = None
    return {
        "computer_name": os.environ.get("COMPUTERNAME") or hostname,
        "hostname": hostname,
        "identity_source": "Windows COMPUTERNAME environment variable / socket.gethostname",
    }


def _netapi_error_code(exc: BaseException) -> int | None:
    args = getattr(exc, "args", ())
    return args[0] if args and isinstance(args[0], int) else None


def _netapi_functional_error(exc: BaseException) -> dict[str, Any]:
    code = _netapi_error_code(exc)
    category = "access_denied" if code in (5, 65) else "provider_failure"
    if code in (50, 124, 2102):
        category = "unsupported"
    return _error(exc, operation="NetShareEnum", category=category, native_code=code)


def _get_share_enum_api() -> tuple[Any, Any, Any]:
    try:
        import win32net
        import win32netcon
        import win32security
        import win32wnet
    except ImportError as exc:
        raise ImportError(
            "pywin32 is required for NetAPI shares and WNet mapping enumeration."
        ) from exc
    return win32net.NetShareEnum, win32net.NetShareGetInfo, win32net


def _enum_share_pages(
    enum_api: Callable[..., tuple[list[dict[str, Any]], int, int]],
    *,
    level: int = NETSHARE_LEVEL,
    preferred_buffer: int = PREFERRED_SHARE_BUFFER,
    max_buffer: int = MAX_SHARE_BUFFER,
) -> tuple[list[dict[str, Any]], int, int, list[dict[str, Any]], bool]:
    shares: list[dict[str, Any]] = []
    pages = 0
    reported_total = 0
    errors: list[dict[str, Any]] = []
    complete = True
    resume = 0
    seen_resume: set[int] = set()
    buffer_size = preferred_buffer

    while True:
        try:
            response = enum_api(None, level, resume, buffer_size)
        except Exception as exc:
            code = _netapi_error_code(exc)
            if code in (NERR_BufTooSmall, ERROR_MORE_DATA) and buffer_size < max_buffer:
                buffer_size = min(buffer_size * 2, max_buffer)
                continue
            errors.append(_netapi_functional_error(exc))
            complete = False
            break
        if not isinstance(response, tuple) or len(response) != 3:
            errors.append(
                {
                    "category": "malformed_provider_output",
                    "operation": "NetShareEnum",
                    "message": "pywin32 NetShareEnum did not return (records, total_entries, resume_handle).",
                }
            )
            complete = False
            break
        records, reported_total, next_resume = response
        if not isinstance(records, list) or not isinstance(next_resume, int):
            errors.append(
                {
                    "category": "malformed_provider_output",
                    "operation": "NetShareEnum",
                    "message": "pywin32 returned unexpected records or resume-handle types.",
                }
            )
            complete = False
            break
        pages += 1
        shares.extend(records)
        if next_resume == 0:
            break
        if next_resume in seen_resume or next_resume == resume:
            errors.append(
                {
                    "category": "pagination_failure",
                    "operation": "NetShareEnum",
                    "message": "The NetAPI resume handle repeated; enumeration stopped to avoid a loop.",
                }
            )
            complete = False
            break
        seen_resume.add(next_resume)
        resume = next_resume

    if complete and reported_total > len(shares):
        errors.append(
            {
                "category": "pagination_incomplete",
                "operation": "NetShareEnum",
                "message": (
                    f"NetAPI reported {reported_total} total shares but only "
                    f"{len(shares)} records were returned."
                ),
            }
        )
        complete = False
    return shares, reported_total, pages, errors, complete


def _sid_string(win32security: Any, sid: Any) -> str | None:
    if sid is None:
        return None
    return str(win32security.ConvertSidToStringSid(sid))


def interpret_security_descriptor(value: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "status": "unavailable",
        "sddl": None,
        "owner_sid": None,
        "group_sid": None,
        "dacl_present": None,
        "dacl_is_null": None,
        "dacl_ace_count": None,
        "interpretation_errors": [],
    }
    if value is None:
        result["status"] = "not_returned_by_provider"
        return result
    try:
        import win32security
    except ImportError as exc:
        result["interpretation_errors"].append(
            _error(exc, operation="win32security import")
        )
        return result
    try:
        result["sddl"] = win32security.ConvertSecurityDescriptorToStringSecurityDescriptor(
            value,
            win32security.SDDL_REVISION_1,
            win32security.OWNER_SECURITY_INFORMATION
            | win32security.GROUP_SECURITY_INFORMATION
            | win32security.DACL_SECURITY_INFORMATION,
        )
        result["status"] = "available"
    except Exception as exc:
        result["interpretation_errors"].append(
            _error(exc, operation="ConvertSecurityDescriptorToStringSecurityDescriptor")
        )

    try:
        owner = value.GetSecurityDescriptorOwner()
        result["owner_sid"] = _sid_string(win32security, owner)
    except Exception as exc:
        result["interpretation_errors"].append(
            _error(exc, operation="GetSecurityDescriptorOwner")
        )
    try:
        group = value.GetSecurityDescriptorGroup()
        result["group_sid"] = _sid_string(win32security, group)
    except Exception as exc:
        result["interpretation_errors"].append(
            _error(exc, operation="GetSecurityDescriptorGroup")
        )
    try:
        control, _revision = value.GetSecurityDescriptorControl()
        present = bool(control & 0x0004)
        acl = value.GetSecurityDescriptorDacl()
        result["dacl_present"] = present
        result["dacl_is_null"] = bool(present and acl is None)
        result["dacl_ace_count"] = (
            int(acl.GetAceCount()) if present and acl is not None else None
        )
    except Exception as exc:
        result["interpretation_errors"].append(
            _error(exc, operation="GetSecurityDescriptorDacl")
        )
    if result["interpretation_errors"] and result["status"] == "available":
        result["status"] = "partially_interpreted"
    return result


def _share_type(type_value: Any) -> tuple[str | None, list[str], str | None]:
    if not isinstance(type_value, int) or isinstance(type_value, bool):
        return None, [], None
    base = type_value & STYPE_MASK
    labels = []
    if type_value & STYPE_SPECIAL:
        labels.append("special")
    if type_value & STYPE_TEMPORARY:
        labels.append("temporary")
    unknown = type_value & ~(STYPE_MASK | STYPE_SPECIAL | STYPE_TEMPORARY)
    return SHARE_BASE_TYPES.get(base), labels, (f"0x{unknown:08X}" if unknown else "0x00000000")


def _is_administrative_share(name: str | None, type_value: Any) -> bool | None:
    if not isinstance(type_value, int) or not isinstance(name, str):
        return None
    if not type_value & STYPE_SPECIAL:
        return False
    base = type_value & STYPE_MASK
    upper_name = name.upper()
    if upper_name == "ADMIN$":
        return True
    return base == 0 and upper_name.endswith("$")


def _normalise_share(raw: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    name = raw.get("netname")
    type_value = raw.get("type")
    type_label, type_flags, unknown_type_bits = _share_type(type_value)
    max_uses_raw = raw.get("max_uses")
    max_uses_unlimited = max_uses_raw == MAX_PREFERRED_LENGTH
    errors: list[dict[str, Any]] = []
    security_value = raw.get("security_descriptor")
    security = interpret_security_descriptor(security_value)
    errors.extend(security.get("interpretation_errors", []))
    observed_at = utc_now()
    return {
        "share_name": name,
        "share_type_flags_raw": type_value,
        "share_type_base_value": (
            type_value & STYPE_MASK if isinstance(type_value, int) else None
        ),
        "share_type": type_label,
        "share_type_flags": type_flags,
        "unknown_share_type_bits_hex": unknown_type_bits,
        "hidden_share_name_indicator": (
            name.endswith("$") if isinstance(name, str) else None
        ),
        "special_share": (
            "special" in type_flags
            if isinstance(type_value, int) and not isinstance(type_value, bool)
            else None
        ),
        "administrative_share": _is_administrative_share(name, type_value),
        "administrative_share_basis": (
            "documented STYPE_SPECIAL flag plus conventional administrative-share name"
            if _is_administrative_share(name, type_value)
            else "not identified from the returned type flag and conventional name"
        ),
        "local_path": raw.get("path"),
        "remark": raw.get("remark"),
        "current_uses": raw.get("current_uses"),
        "maximum_uses_raw": max_uses_raw,
        "maximum_uses": None if max_uses_unlimited else max_uses_raw,
        "maximum_uses_is_unlimited": max_uses_unlimited,
        "legacy_permissions_value": raw.get("permissions"),
        "reserved_value": raw.get("reserved"),
        "security_descriptor": security,
        "information_level": NETSHARE_LEVEL,
        "provider": "pywin32 win32net.NetShareEnum / NetShareGetInfo",
        "observed_at_utc": observed_at,
        "observed_at_local": utc_to_local(observed_at),
        "execution_account": context.get("account_name"),
        "field_statuses": {
            "local_path": "not_applicable"
            if type_label == "interprocess_communication" and not raw.get("path")
            else ("available" if raw.get("path") is not None else "unavailable"),
            "security_descriptor": security["status"],
            "smb_extended_configuration": "not_queried",
            "password_member": "intentionally_not_serialized",
        },
        "errors": errors,
    }


def enumerate_local_shares(
    *,
    enum_api: Callable[..., tuple[list[dict[str, Any]], int, int]] | None = None,
    get_info_api: Callable[..., dict[str, Any]] | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    context = context or execution_context()
    errors: list[dict[str, Any]] = []
    try:
        if enum_api is None or get_info_api is None:
            resolved_enum, resolved_get, _ = _get_share_enum_api()
            enum_api = enum_api or resolved_enum
            get_info_api = get_info_api or resolved_get
        raw_shares, reported_total, pages, enum_errors, complete = _enum_share_pages(enum_api)
        errors.extend(enum_errors)
    except (ImportError, AttributeError, OSError, TypeError) as exc:
        return {
            "status": "failed",
            "enumeration_complete": False,
            "records": [],
            "reported_total_entries": None,
            "pages": 0,
            "errors": [_error(exc, operation="NetShareEnum provider initialization")],
        }

    records: list[dict[str, Any]] = []
    for raw in raw_shares:
        if not isinstance(raw, dict):
            errors.append(
                {
                    "category": "malformed_provider_output",
                    "operation": "NetShareEnum",
                    "message": "A share result was not a dictionary; it was retained as an error.",
                }
            )
            complete = False
            continue
        enriched = dict(raw)
        name = raw.get("netname")
        record_errors: list[dict[str, Any]] = []
        if isinstance(name, str) and get_info_api is not None:
            try:
                additional = get_info_api(None, name, NETSHARE_LEVEL)
                if isinstance(additional, dict):
                    enriched.update(
                        {key: value for key, value in additional.items() if key != "passwd"}
                    )
                else:
                    record_errors.append(
                        {
                            "category": "malformed_provider_output",
                            "operation": "NetShareGetInfo",
                            "message": "NetShareGetInfo did not return a dictionary; enumeration values were retained.",
                        }
                    )
            except Exception as exc:
                record_errors.append(
                    _error(
                        exc,
                        operation="NetShareGetInfo",
                        native_code=_netapi_error_code(exc),
                    )
                )
        else:
            record_errors.append(
                {
                    "category": "malformed_provider_output",
                    "operation": "NetShareGetInfo",
                    "message": "Share name was unavailable; enrichment query could not be made.",
                }
            )
        record = _normalise_share(enriched, context)
        record["errors"].extend(record_errors)
        if record_errors:
            complete = False
        records.append(record)

    status = "success" if complete and not errors else "partial" if records else "failed"
    return {
        "status": status,
        "enumeration_complete": complete,
        "records": records,
        "reported_total_entries": reported_total,
        "pages": pages,
        "errors": errors,
    }


def _netresource_record(item: Any) -> dict[str, Any]:
    return {
        "scope_value": item.dwScope,
        "resource_type_value": item.dwType,
        "display_type_value": item.dwDisplayType,
        "usage_flags_value": item.dwUsage,
        "local_name": item.localName,
        "remote_name": item.remoteName,
        "comment": item.comment,
        "provider_name": item.provider,
    }


def _resource_labels(record: dict[str, Any]) -> dict[str, Any]:
    try:
        import win32netcon
    except ImportError:
        win32netcon = None
    def find_label(prefix: str, value: Any) -> str | None:
        if win32netcon is None or not isinstance(value, int):
            return None
        return next(
            (
                name.removeprefix(prefix).lower()
                for name in dir(win32netcon)
                if name.startswith(prefix) and getattr(win32netcon, name) == value
            ),
            None,
        )

    usage = record["usage_flags_value"]
    usage_labels = []
    if win32netcon is not None:
        for name in dir(win32netcon):
            if name.startswith("RESOURCEUSAGE_"):
                value = getattr(win32netcon, name)
                if isinstance(value, int) and value and usage & value == value:
                    usage_labels.append(name.removeprefix("RESOURCEUSAGE_").lower())
    return {
        "scope": find_label("RESOURCE_", record["scope_value"]),
        "resource_type": find_label("RESOURCETYPE_", record["resource_type_value"]),
        "display_type": find_label("RESOURCEDISPLAYTYPE_", record["display_type_value"]),
        "usage_flags": sorted(set(usage_labels)),
    }


class WNetProvider:
    """Read existing WNet connections using pywin32 without global browsing."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OSError("WNet network-provider APIs require Windows.")
        import win32netcon
        import win32wnet

        self._netcon = win32netcon
        self._wnet = win32wnet

    def enumerate_scope(self, scope: int, scope_name: str) -> dict[str, Any]:
        try:
            handle = self._wnet.WNetOpenEnum(
                scope, self._netcon.RESOURCETYPE_ANY, 0, None
            )
        except Exception as exc:
            return {
                "status": "failed",
                "enumeration_complete": False,
                "records": [],
                "pages": 0,
                "errors": [
                    _error(
                        exc,
                        operation="WNetOpenEnum",
                        native_code=_netapi_error_code(exc),
                    )
                ],
            }

        records: list[dict[str, Any]] = []
        errors: list[dict[str, Any]] = []
        complete = True
        pages = 0
        max_entries = WNET_BATCH_ENTRIES
        try:
            while True:
                try:
                    batch = self._wnet.WNetEnumResource(handle, max_entries)
                except Exception as exc:
                    code = _netapi_error_code(exc)
                    if code == ERROR_MORE_DATA and max_entries > 1:
                        max_entries = max(1, max_entries // 2)
                        continue
                    if code == ERROR_NO_MORE_ITEMS:
                        break
                    errors.append(
                        _error(
                            exc,
                            operation="WNetEnumResource",
                            native_code=code,
                        )
                    )
                    complete = False
                    break
                if not isinstance(batch, list):
                    errors.append(
                        {
                            "category": "malformed_provider_output",
                            "operation": "WNetEnumResource",
                            "message": "pywin32 WNetEnumResource did not return a list.",
                        }
                    )
                    complete = False
                    break
                if not batch:
                    break
                pages += 1
                for item in batch:
                    try:
                        records.append(_netresource_record(item))
                    except (AttributeError, TypeError, ValueError) as exc:
                        errors.append(_error(exc, operation="PyNETRESOURCE decode"))
                        complete = False
                        break
                if not complete:
                    break
        finally:
            try:
                self._wnet.WNetCloseEnum(handle)
            except Exception as exc:
                errors.append(
                    _error(exc, operation="WNetCloseEnum", native_code=_netapi_error_code(exc))
                )
                complete = False
        status_name = "success" if complete and not errors else "partial" if records else "failed"
        return {
            "status": status_name,
            "enumeration_complete": complete,
            "records": records,
            "pages": pages,
            "errors": errors,
        }

    def get_connection(self, local_name: str) -> tuple[str | None, dict[str, Any] | None]:
        try:
            return self._wnet.WNetGetConnection(local_name), None
        except Exception as exc:
            code = _netapi_error_code(exc)
            if code == ERROR_NOT_CONNECTED:
                return None, {
                    "category": "not_connected",
                    "operation": "WNetGetConnection",
                    "message": str(exc),
                    "native_code": code,
                }
            return None, _error(
                exc,
                operation="WNetGetConnection",
                native_code=code,
            )


def _mapping_record(
    raw: dict[str, Any],
    *,
    source_scope: str,
    provider: WNetProvider | Any,
    context: dict[str, Any],
    also_connected: bool = False,
) -> dict[str, Any]:
    record = dict(raw)
    record.update(_resource_labels(record))
    record["enumeration_source"] = source_scope
    record["mapping_state"] = (
        "reported_connected" if source_scope == "connected"
        else "remembered_not_confirmed_connected"
    )
    record["also_seen_in_connected_scope"] = bool(also_connected)
    record["execution_account"] = context.get("account_name")
    record["execution_session_id"] = context.get("session_id")
    record["observed_at_utc"] = utc_now()
    record["observed_at_local"] = utc_to_local(record["observed_at_utc"])
    record["field_statuses"] = {"connection_query": "not_applicable"}
    record["errors"] = []
    local_name = record.get("local_name")
    if isinstance(local_name, str) and local_name:
        try:
            target, query_error = provider.get_connection(local_name)
        except Exception as exc:
            target = None
            query_error = _error(exc, operation="WNetGetConnectionW")
        record["wnet_get_connection_remote_name"] = target
        if query_error:
            record["errors"].append(query_error)
            record["field_statuses"]["connection_query"] = (
                "not_connected" if query_error["category"] == "not_connected" else "failed"
            )
        else:
            record["field_statuses"]["connection_query"] = "available"
    else:
        record["wnet_get_connection_remote_name"] = None
        record["field_statuses"]["connection_query"] = "not_applicable"
    return record


def enumerate_network_resources(
    *,
    provider: WNetProvider | Any | None = None,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    context = context or execution_context()
    try:
        if provider is None:
            provider = WNetProvider()
        import win32netcon
        connected_result = provider.enumerate_scope(
            win32netcon.RESOURCE_CONNECTED, "connected"
        )
        remembered_result = provider.enumerate_scope(
            win32netcon.RESOURCE_REMEMBERED, "remembered"
        )
    except (ImportError, AttributeError, OSError) as exc:
        error = _error(exc, operation="WNet provider initialization")
        failed = {
            "status": "failed",
            "enumeration_complete": False,
            "records": [],
            "pages": 0,
            "errors": [error],
        }
        return {
            "connected": failed,
            "remembered": dict(failed),
        }

    connected_keys = {
        (item.get("local_name"), item.get("remote_name"), item.get("provider_name"))
        for item in connected_result["records"]
    }
    connected = [
        _mapping_record(
            raw,
            source_scope="connected",
            provider=provider,
            context=context,
        )
        for raw in connected_result["records"]
    ]
    remembered = [
        _mapping_record(
            raw,
            source_scope="remembered",
            provider=provider,
            context=context,
            also_connected=(
                raw.get("local_name"),
                raw.get("remote_name"),
                raw.get("provider_name"),
            )
            in connected_keys,
        )
        for raw in remembered_result["records"]
    ]
    for category, result in (("connected", connected_result), ("remembered", remembered_result)):
        field_errors = [
            error
            for record in (connected if category == "connected" else remembered)
            for error in record["errors"]
            if error["category"] != "not_connected"
        ]
        if field_errors and result["status"] == "success":
            result["status"] = "partial"
        result["errors"].extend(field_errors)
    return {"connected": {**connected_result, "records": connected}, "remembered": {**remembered_result, "records": remembered}}


def _provider_summary(name: str, api: str, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "provider": name,
        "api": api,
        "status": result["status"],
        "enumeration_complete": result["enumeration_complete"],
        "records_returned": len(result["records"]),
        "pages": result.get("pages"),
        "reported_total_entries": result.get("reported_total_entries"),
        "errors": result["errors"],
    }


def enumerate_supplemental_sources(*, runner: Callable[..., Any] = subprocess.run) -> dict[str, Any]:
    """Keep independent provider observations without conflating CIM and NetAPI records."""
    smb_share_access_query = r"""
$records = @(); $errors = @(); $complete = $true
try {
    $shares = @(Get-SmbShare -ErrorAction Stop)
    foreach ($share in $shares) {
        try {
            $accessEntries = @(Get-SmbShareAccess -Name $share.Name -ScopeName $share.ScopeName -ErrorAction Stop)
            foreach ($entry in $accessEntries) {
                $records += [pscustomobject]@{
                    share_name = [string]$share.Name
                    scope_name = [string]$share.ScopeName
                    account_name = [string]$entry.AccountName
                    access_control_type = $entry.AccessControlType.ToString()
                    access_right = $entry.AccessRight.ToString()
                }
            }
        } catch {
            $complete = $false
            $errors += [pscustomobject]@{
                operation = 'Get-SmbShareAccess'
                share_name = [string]$share.Name
                scope_name = [string]$share.ScopeName
                message = $_.Exception.Message
            }
        }
    }
} catch {
    $complete = $false
    $errors += [pscustomobject]@{
        operation = 'Get-SmbShare'
        message = $_.Exception.Message
    }
}
$status = if ($complete) { 'success' } elseif ($records.Count) { 'partial' } else { 'failed' }
ConvertTo-Json -InputObject ([pscustomobject]@{
    status = $status
    enumeration_complete = $complete
    count = $records.Count
    records = @($records)
    errors = @($errors)
}) -Depth 5 -Compress
"""
    smb_sessions_query = r"""
$records = @(); $errors = @(); $complete = $true
try {
    $sessions = @(Get-SmbSession -ErrorAction Stop)
    foreach ($session in $sessions) {
        $records += [pscustomobject]@{
            session_id = $session.SessionId
            client_computer = [string]$session.ClientComputerName
            client_username = [string]$session.ClientUserName
            dialect = [string]$session.Dialect
            open_file_count = $session.NumOpens
        }
    }
} catch {
    $complete = $false
    $errors += [pscustomobject]@{
        operation = 'Get-SmbSession'
        message = $_.Exception.Message
    }
}
$status = if ($complete) { 'success' } elseif ($records.Count) { 'partial' } else { 'failed' }
ConvertTo-Json -InputObject ([pscustomobject]@{
    status = $status
    enumeration_complete = $complete
    count = $records.Count
    records = @($records)
    errors = @($errors)
}) -Depth 5 -Compress
"""
    smb_open_files_query = r"""
$records = @(); $errors = @(); $complete = $true
try {
    $openFiles = @(Get-SmbOpenFile -ErrorAction Stop)
    foreach ($openFile in $openFiles) {
        $records += [pscustomobject]@{
            file_id = $openFile.FileId
            session_id = $openFile.SessionId
            client_computer = [string]$openFile.ClientComputerName
            client_username = [string]$openFile.ClientUserName
            path = [string]$openFile.Path
        }
    }
} catch {
    $complete = $false
    $errors += [pscustomobject]@{
        operation = 'Get-SmbOpenFile'
        message = $_.Exception.Message
    }
}
$status = if ($complete) { 'success' } elseif ($records.Count) { 'partial' } else { 'failed' }
ConvertTo-Json -InputObject ([pscustomobject]@{
    status = $status
    enumeration_complete = $complete
    count = $records.Count
    records = @($records)
    errors = @($errors)
}) -Depth 5 -Compress
"""
    queries = {
        "cim_local_shares": "Get-CimInstance Win32_Share | Select-Object Name,Path,Description,Type,AllowMaximum | ConvertTo-Json -Depth 3",
        "net_use": "& net.exe use; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }",
        "smb_connections": "Get-SmbConnection | Select-Object ServerName,ShareName,UserName,Dialect | ConvertTo-Json -Depth 3",
        "smb_share_access": smb_share_access_query,
        "smb_sessions": smb_sessions_query,
        "smb_open_files": smb_open_files_query,
    }
    results = {}
    for name, query in queries.items():
        records = []
        errors = []
        raw_output = None
        try:
            response = runner(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                 "$ErrorActionPreference='Stop'; [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new(); " + query],
                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
            )
            raw_output = response.stdout.strip()
            if response.returncode != 0:
                raise RuntimeError(f"Exit {response.returncode}: {response.stderr.strip()}")
            if name == "net_use":
                records = [line for line in raw_output.splitlines()
                           if line.strip().startswith("OK") or "\\\\" in line]
            elif name in {"smb_share_access", "smb_sessions", "smb_open_files"}:
                parsed = json.loads(raw_output)
                if not isinstance(parsed, dict):
                    raise ValueError("Expected a query result object")
                records = parsed.get("records")
                errors = parsed.get("errors")
                if (
                    not isinstance(records, list)
                    or any(not isinstance(row, dict) for row in records)
                    or not isinstance(errors, list)
                    or any(not isinstance(error, dict) for error in errors)
                    or parsed.get("status") not in {"success", "partial", "failed"}
                    or not isinstance(parsed.get("enumeration_complete"), bool)
                ):
                    raise ValueError("Malformed SMB query result")
                results[name] = {
                    "status": parsed["status"],
                    "enumeration_complete": parsed["enumeration_complete"],
                    "count": len(records),
                    "records": records,
                    "errors": errors,
                    "raw_output": raw_output,
                }
                continue
            else:
                parsed = json.loads(raw_output) if raw_output else []
                records = [parsed] if isinstance(parsed, dict) else parsed
                if not isinstance(records, list) or any(not isinstance(row, dict) for row in records):
                    raise ValueError("Expected a JSON object or array of objects")
        except (OSError, subprocess.SubprocessError, ValueError, RuntimeError) as exc:
            records = []
            errors.append(_error(exc, operation=name))
        results[name] = {
            "status": "failed" if errors else "success",
            "enumeration_complete": not errors,
            "count": len(records), "records": records, "errors": errors,
            "raw_output": raw_output,
        }
    return results


def collect_network_shares(
    *,
    context_provider: Callable[[], dict[str, Any]] = execution_context,
    machine_provider: Callable[[], dict[str, Any]] = machine_identity,
    share_enumerator: Callable[..., dict[str, Any]] = enumerate_local_shares,
    resource_enumerator: Callable[..., dict[str, Any]] = enumerate_network_resources,
    supplemental_enumerator: Callable[[], dict[str, Any]] = enumerate_supplemental_sources,
) -> dict[str, Any]:
    started = utc_now()
    context = context_provider()
    machine = machine_provider()
    share_result = share_enumerator(context=context)
    resource_result = resource_enumerator(context=context)
    supplemental = supplemental_enumerator()
    ended = utc_now()
    hosted_records = share_result["records"]
    connected_records = resource_result["connected"]["records"]
    remembered_records = resource_result["remembered"]["records"]
    providers = [
        _provider_summary(
            "Windows NetAPI / pywin32",
            "NetShareEnum(level=502) + NetShareGetInfo(level=502)",
            share_result,
        ),
        _provider_summary(
            "Windows Network Provider / WNet",
            "WNetOpenEnum(RESOURCE_CONNECTED) + WNetEnumResource",
            resource_result["connected"],
        ),
        _provider_summary(
            "Windows Network Provider / WNet",
            "WNetOpenEnum(RESOURCE_REMEMBERED) + WNetEnumResource",
            resource_result["remembered"],
        ),
    ]
    categories = {
        "hosted_shares": {
            "status": share_result["status"],
            "enumeration_complete": share_result["enumeration_complete"],
            "count": len(hosted_records),
            "records": hosted_records,
            "reported_total_entries": share_result["reported_total_entries"],
            "pages": share_result["pages"],
            "errors": share_result["errors"],
        },
        "connected_resources": {
            "status": resource_result["connected"]["status"],
            "enumeration_complete": resource_result["connected"]["enumeration_complete"],
            "count": len(connected_records),
            "records": connected_records,
            "pages": resource_result["connected"]["pages"],
            "errors": resource_result["connected"]["errors"],
        },
        "remembered_mappings": {
            "status": resource_result["remembered"]["status"],
            "enumeration_complete": resource_result["remembered"]["enumeration_complete"],
            "count": len(remembered_records),
            "records": remembered_records,
            "pages": resource_result["remembered"]["pages"],
            "errors": resource_result["remembered"]["errors"],
        },
    }
    categories.update(supplemental)
    for name, api in (("cim_local_shares", "CIM Win32_Share"),
                      ("net_use", "net use"),
                      ("smb_connections", "Get-SmbConnection"),
                      ("smb_share_access", "Get-SmbShare / Get-SmbShareAccess"),
                      ("smb_sessions", "Get-SmbSession"),
                      ("smb_open_files", "Get-SmbOpenFile")):
        providers.append(_provider_summary(name, api, supplemental[name]))
    category_statuses = [category["status"] for category in categories.values()]
    all_complete = all(category["enumeration_complete"] for category in categories.values())
    status = (
        "success"
        if all_complete and all(value == "success" for value in category_statuses)
        else "partial"
        if any(value != "failed" for value in category_statuses)
        else "failed"
    )
    if not all_complete and status != "failed":
        status = "partial"
    return {
        "artifact_id": ARTIFACT_ID,
        "collection_started_at_utc": started,
        "collection_started_at_local": utc_to_local(started),
        "collection_ended_at_utc": ended,
        "collection_ended_at_local": utc_to_local(ended),
        "machine_identity": machine,
        "execution_context": context,
        "status": status,
        "enumeration_complete": all_complete,
        "providers_attempted": providers,
        "counts": {
            "hosted_shares": len(hosted_records),
            "connected_resources": len(connected_records),
            "remembered_mappings": len(remembered_records),
            **{name: result["count"] for name, result in supplemental.items()},
            "total_records": sum(category["count"] for category in categories.values()),
        },
        "categories": categories,
        "limitations": LIMITATIONS,
        "output_path": None,
    }


def _format_json(value: Any, indent: int = 0) -> str:
    prefix = " " * indent
    if isinstance(value, dict):
        if not value:
            return "{}"
        lines = [
            f"{' ' * (indent + 2)}{json.dumps(key, ensure_ascii=False)}: "
            f"{_format_json(item, indent + 2)}"
            for key, item in value.items()
        ]
        return "{\n" + ",\n".join(lines) + "\n" + prefix + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        separator = ",\n\n" if all(isinstance(item, dict) for item in value) else ",\n"
        return (
            "[\n"
            + separator.join(
                " " * (indent + 2) + _format_json(item, indent + 2)
                for item in value
            )
            + "\n"
            + prefix
            + "]"
        )
    return json.dumps(value, ensure_ascii=False)


def resolve_output_path(
    output_dir: str | os.PathLike[str],
    *,
    overwrite: bool = False,
    now: datetime | None = None,
) -> Path:
    raw = os.path.expandvars(os.path.expanduser(os.fspath(output_dir).strip().strip('"')))
    if not raw:
        raise ValueError("The output directory cannot be empty.")
    directory = Path(raw).resolve(strict=True)
    if not directory.is_dir():
        raise NotADirectoryError(f"Output destination is not a directory: {directory}")
    default_file = directory / "network_shares.json"
    if overwrite or not default_file.exists():
        return default_file
    timestamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%S%fZ")
    candidate = directory / f"network_shares_{timestamp}.json"
    sequence = 1
    while candidate.exists():
        candidate = directory / f"network_shares_{timestamp}_{sequence}.json"
        sequence += 1
    return candidate


def write_json(path: Path, document: dict[str, Any], *, overwrite: bool) -> None:
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write((_format_json(document) + "\n").encode("utf-8"))
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            os.rename(temporary, path)
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def _interactive_output_dir() -> str:
    answer = input(
        "Enter a custom save folder, or press Enter to save in this artifact folder. "
    ).strip().strip('"')
    return answer or str(Path(__file__).resolve().parent)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only inventory of local hosted shares and visible network mappings."
    )
    parser.add_argument(
        "--output-dir",
        help="Existing directory for network_shares.json; no prompt when supplied.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Explicitly replace network_shares.json in the selected output directory.",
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
            else args.output_dir or str(Path(__file__).resolve().parent)
        )
        output_path = resolve_output_path(output_dir, overwrite=args.overwrite)
        report = collect_network_shares()
        report["output_path"] = str(output_path)
        write_json(output_path, report, overwrite=args.overwrite)
        print(
            f"A51 {report['status']}: "
            f"{report['counts']['total_records']} records; "
            f"complete={report['enumeration_complete']}; output={output_path}"
        )
        return (
            EXIT_SUCCESS
            if report["status"] == "success"
            else EXIT_PARTIAL
            if report["status"] == "partial"
            else EXIT_FAILURE
        )
    except (OSError, ValueError, TypeError) as exc:
        print(f"A51 collection failed: {exc}", file=sys.stderr)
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
