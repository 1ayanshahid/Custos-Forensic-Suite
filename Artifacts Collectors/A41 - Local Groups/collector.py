"""Read-only local Windows group and direct-membership inventory (artifact A41)."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import winreg
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

ARTIFACT_ID = "A41"
LOCAL_TIME_BASIS = (
    "Host-configured local timezone; ISO 8601 numeric UTC offset is included."
)
EXIT_SUCCESS = 0
EXIT_PARTIAL = 1
EXIT_FAILURE = 2
DEFAULT_OUTPUT_DIRECTORY = Path(__file__).resolve().parent / "Local Groups_Output"
GROUP_ENUM_LEVEL = 1
GROUP_ENUM_FALLBACK_LEVEL = 0
GROUP_INFO_LEVEL = 1
MEMBER_LEVELS = (2, 1, 0)
MAX_PREFERRED_LENGTH = -1
ERROR_ACCESS_DENIED = 5
ERROR_INVALID_LEVEL = 124
ERROR_MORE_DATA = 234
ERROR_NO_SUCH_ALIAS = 1376
NERR_GROUP_NOT_FOUND = 2220
PRODUCT_OPTIONS_KEY = r"SYSTEM\CurrentControlSet\Control\ProductOptions"
SID_USE_LABELS = {
    1: "user",
    2: "group",
    3: "domain",
    4: "alias",
    5: "well_known_group",
    6: "deleted_account",
    7: "invalid",
    8: "unknown",
    9: "computer",
    10: "label",
    11: "logon_session",
}

POWERSHELL_LOCAL_GROUP_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
try {
    $records = @(Get-LocalGroup -ErrorAction Stop | ForEach-Object {
        $group = $_
        [ordered]@{
            name = [string]$group.Name
            description = if ($null -ne $group.Description) { [string]$group.Description } else { $null }
            sid = if ($null -ne $group.SID) { [string]$group.SID.Value } else { $null }
        }
    })
    ConvertTo-Json -InputObject $records -Compress -Depth 3
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 2
}
"""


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


def local_time_from_utc(timestamp: str) -> str | None:
    try:
        parsed = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.utcoffset() is None:
        return None
    return parsed.astimezone().isoformat(timespec="microseconds")


def _native_code(exc: BaseException) -> int | None:
    code = getattr(exc, "winerror", None)
    if isinstance(code, int):
        return code
    args = getattr(exc, "args", ())
    if args and isinstance(args[0], int):
        return args[0]
    return None


def _error_record(exc: BaseException, *, operation: str) -> dict[str, Any]:
    code = _native_code(exc)
    if code == ERROR_ACCESS_DENIED:
        category = "access_denied"
    elif code == ERROR_INVALID_LEVEL:
        category = "unsupported_information_level"
    elif code in (ERROR_NO_SUCH_ALIAS, NERR_GROUP_NOT_FOUND):
        category = "group_disappeared_or_not_found"
    elif code == ERROR_MORE_DATA:
        category = "incomplete_enumeration"
    else:
        category = "provider_failure"
    return {
        "operation": operation,
        "category": category,
        "type": type(exc).__name__,
        "native_code": code,
        "message": str(exc),
    }


def _scope_result() -> dict[str, Any]:
    if sys.platform != "win32":
        return {
            "status": "unsupported",
            "product_type": None,
            "classification": "unsupported_platform",
            "error": "A41 uses the local Windows SAM and is supported only on Windows.",
        }
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, PRODUCT_OPTIONS_KEY) as key:
            product_type, _ = winreg.QueryValueEx(key, "ProductType")
    except OSError as exc:
        return {
            "status": "failed",
            "product_type": None,
            "classification": "scope_unverified",
            "error": _error_record(exc, operation="read_windows_product_type"),
        }
    classification = {
        "WinNT": "workstation",
        "ServerNT": "member_or_standalone_server",
        "LanmanNT": "domain_controller",
    }.get(product_type, "unknown")
    return {
        "status": (
            "unsupported" if classification == "domain_controller" else
            "success" if classification in {"workstation", "member_or_standalone_server"} else
            "failed"
        ),
        "product_type": product_type,
        "classification": classification,
        "error": None,
    }


class PyWin32NetApi:
    """Thin adapter over read-only pywin32 NetAPI operations."""

    def __init__(self) -> None:
        if sys.platform != "win32":
            raise OSError("A41 requires Windows and pywin32.")
        import win32net
        import win32security

        self._win32net = win32net
        self._win32security = win32security

    def computer_name(self) -> str:
        import win32api

        return win32api.GetComputerName()

    def group_enum(self, level: int, resume_handle: int) -> tuple[Any, int, int]:
        return self._win32net.NetLocalGroupEnum(None, level, resume_handle)

    def group_get_info(self, group_name: str, level: int) -> dict[str, Any]:
        return self._win32net.NetLocalGroupGetInfo(None, group_name, level)

    def member_enum(
        self, group_name: str, level: int, resume_handle: int
    ) -> tuple[Any, int, int]:
        return self._win32net.NetLocalGroupGetMembers(
            None, group_name, level, resume_handle
        )

    def sid_to_string(self, sid: Any) -> str:
        return self._win32security.ConvertSidToStringSid(sid)


def enumerate_local_groups(
    api: Any,
    *,
    now_provider: Callable[[], str] = utc_now,
) -> dict[str, Any]:
    records: list[dict[str, Any]] = []
    pages: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    levels_tried: list[int] = []
    selected_level: int | None = None
    resume = 0
    seen_resume: set[int] = set()
    complete = False
    total_hint: int | None = None
    status = "failed"

    for level in (GROUP_ENUM_LEVEL, GROUP_ENUM_FALLBACK_LEVEL):
        if selected_level is not None:
            break
        levels_tried.append(level)
        try:
            page, total_hint, next_resume = api.group_enum(level, resume)
            selected_level = level
        except Exception as exc:
            error = _error_record(exc, operation="NetLocalGroupEnum")
            if level == GROUP_ENUM_LEVEL and error["category"] == "unsupported_information_level":
                warnings.append(
                    {
                        "category": "unsupported_information_level_fallback",
                        "message": "NetLocalGroupEnum level 1 was rejected; level 0 returns names only.",
                        "attempted_level": level,
                        "fallback_level": GROUP_ENUM_FALLBACK_LEVEL,
                        "error": error,
                    }
                )
                continue
            errors.append(error)
            break

        while True:
            observed_at = now_provider()
            if not isinstance(page, list):
                errors.append(
                    {
                        "category": "unexpected_provider_result",
                        "operation": "NetLocalGroupEnum",
                        "message": "The provider page was not a list.",
                    }
                )
                break
            page_entry_count = len(page)
            invalid_entries = 0
            for item in page:
                if not isinstance(item, dict):
                    invalid_entries += 1
                    errors.append(
                        {
                            "category": "unexpected_provider_record",
                            "operation": "NetLocalGroupEnum",
                            "message": "A group entry was not a mapping and could not be identified.",
                        }
                    )
                    continue
                name = item.get("name")
                if not isinstance(name, str) or not name:
                    invalid_entries += 1
                    errors.append(
                        {
                            "category": "unexpected_provider_record",
                            "operation": "NetLocalGroupEnum",
                            "message": "A group entry had no usable name; it is retained as an error but cannot be enriched.",
                        }
                    )
                    continue
                enum_comment = item.get("comment")
                if enum_comment is not None and not isinstance(enum_comment, str):
                    enum_comment = None
                    errors.append(
                        {
                            "category": "unexpected_provider_field",
                            "operation": "NetLocalGroupEnum",
                            "group_name": name,
                            "field": "comment",
                            "message": "The comment was not a string.",
                        }
                    )
                records.append(
                    {
                        "group_name": name,
                        "description": enum_comment,
                        "group_sid": None,
                        "group_sid_source": None,
                        "group_sid_type": None,
                        "builtin_classification": {
                            "status": "not_available",
                            "reason": "NetAPI group enumeration and information levels do not return a group SID.",
                        },
                        "provider": "pywin32 win32net.NetLocalGroupEnum",
                        "enumeration_information_level": level,
                        "metadata_information_level": None,
                        "observed_at_utc": observed_at,
                        "observed_at_local": local_time_from_utc(observed_at),
                        "metadata_status": (
                            "available" if level == 1 and enum_comment is not None else
                            "empty_or_unavailable" if level == 1 else
                            "not_returned_by_information_level"
                        ),
                        "membership_status": "not_started",
                        "membership_complete": False,
                        "direct_member_count": None,
                        "observed_member_count": 0,
                        "member_enumeration": {
                            "information_levels_tried": [],
                            "pages": [],
                            "status": "not_started",
                            "complete": False,
                            "total_entries_hint": None,
                            "resume_handle": 0,
                        },
                        "members": [],
                        "errors": [],
                    }
                )
            pages.append(
                {
                    "information_level": level,
                    "entries_read": page_entry_count,
                    "invalid_entries": invalid_entries,
                    "total_entries_hint": (
                        total_hint
                        if isinstance(total_hint, int) and not isinstance(total_hint, bool)
                        else None
                    ),
                    "resume_handle": next_resume,
                    "observed_at_utc": observed_at,
                    "observed_at_local": local_time_from_utc(observed_at),
                }
            )
            if invalid_entries:
                break
            if not isinstance(next_resume, int) or isinstance(next_resume, bool):
                errors.append(
                    {
                        "category": "unexpected_provider_result",
                        "operation": "NetLocalGroupEnum",
                        "message": "The resume handle was not an integer.",
                    }
                )
                break
            if next_resume == 0:
                complete = True
                status = "success"
                break
            if next_resume in seen_resume or next_resume == resume:
                errors.append(
                    {
                        "category": "pagination_no_progress",
                        "operation": "NetLocalGroupEnum",
                        "resume_handle": next_resume,
                    }
                )
                break
            seen_resume.add(next_resume)
            resume = next_resume
            try:
                page, total_hint, next_resume = api.group_enum(level, resume)
            except Exception as exc:
                errors.append(
                    _error_record(exc, operation="NetLocalGroupEnum continued page")
                )
                break
        break

    if not complete and records:
        status = "partial"
    elif not complete:
        status = "failed"
    return {
        "groups": records,
        "levels_tried": levels_tried,
        "selected_level": selected_level,
        "pages": pages,
        "complete": complete,
        "status": status,
        "total_entries_hint": total_hint,
        "resume_handle": resume,
        "errors": errors,
        "warnings": warnings,
    }


def _safe_provider_scalar(value: Any) -> str | int | float | bool | None:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return None


def _sid_to_string(api: Any, value: Any) -> tuple[str | None, dict[str, Any] | None]:
    if value is None:
        return None, None
    if isinstance(value, str):
        sid_text = value
    else:
        try:
            sid_text = api.sid_to_string(value)
        except Exception as exc:
            return None, _error_record(exc, operation="ConvertSidToStringSid")
    if not isinstance(sid_text, str):
        return None, {
            "category": "unexpected_provider_value",
            "operation": "ConvertSidToStringSid",
            "message": "SID conversion returned a non-string value.",
        }
    return sid_text, None


def _sid_type(value: Any) -> tuple[str | int | float | bool | None, str]:
    safe_value = _safe_provider_scalar(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return value, SID_USE_LABELS.get(value, "unknown_provider_sid_type")
    if value is None:
        return None, "not_returned"
    return safe_value, "unknown_provider_sid_type"


def normalize_member(
    provider_record: Any,
    *,
    information_level: int,
    api: Any,
    observed_at_utc: str,
) -> dict[str, Any]:
    errors: list[dict[str, Any]] = []
    if not isinstance(provider_record, dict):
        return {
            "sid": None,
            "original_provider_name": None,
            "resolved_account_name": None,
            "domain_or_computer": None,
            "qualified_name": None,
            "sid_type_value": None,
            "sid_type_label": "not_available",
            "resolution_status": "provider_record_invalid",
            "provider": "pywin32 win32net.NetLocalGroupGetMembers",
            "information_level": information_level,
            "observed_at_utc": observed_at_utc,
            "observed_at_local": local_time_from_utc(observed_at_utc),
            "errors": [
                {
                    "category": "unexpected_provider_record",
                    "message": "Member entry was not a mapping.",
                }
            ],
        }

    sid, sid_error = _sid_to_string(api, provider_record.get("sid"))
    if sid_error:
        errors.append(sid_error)
    raw_name = provider_record.get("domainandname")
    if not isinstance(raw_name, str):
        raw_name = provider_record.get("name")
    if not isinstance(raw_name, str):
        raw_name = None
        if provider_record.get("domainandname") is not None or provider_record.get("name") is not None:
            errors.append(
                {
                    "category": "unexpected_provider_field",
                    "field": "domainandname/name",
                    "message": "Provider member name was not a string.",
                }
            )
    if raw_name and "\\" in raw_name:
        domain, resolved_name = raw_name.split("\\", 1)
        domain_or_computer = domain or None
        qualified_name = raw_name
    else:
        resolved_name = raw_name
        domain_or_computer = None
        qualified_name = None
    sid_type_value, sid_type_label = _sid_type(provider_record.get("sidusage"))
    if sid is None and resolved_name is None:
        resolution_status = "sid_and_name_unavailable"
    elif sid is None:
        resolution_status = "name_available_sid_unresolved"
    elif resolved_name is None:
        resolution_status = "sid_preserved_name_unavailable"
    else:
        resolution_status = "provider_name_available_no_additional_lookup"
    return {
        "sid": sid,
        "original_provider_name": raw_name,
        "resolved_account_name": resolved_name,
        "domain_or_computer": domain_or_computer,
        "qualified_name": qualified_name,
        "sid_type_value": sid_type_value,
        "sid_type_label": sid_type_label,
        "resolution_status": resolution_status,
        "provider": "pywin32 win32net.NetLocalGroupGetMembers",
        "information_level": information_level,
        "observed_at_utc": observed_at_utc,
        "observed_at_local": local_time_from_utc(observed_at_utc),
        "errors": errors,
    }


def enumerate_group_members(
    api: Any,
    group_name: str,
    *,
    now_provider: Callable[[], str] = utc_now,
) -> dict[str, Any]:
    members: list[dict[str, Any]] = []
    pages: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    levels_tried: list[int] = []
    selected_level: int | None = None
    resume = 0
    seen_resume: set[int] = set()
    total_hint: int | None = None
    complete = False
    status = "failed"

    for level in MEMBER_LEVELS:
        if selected_level is not None:
            break
        levels_tried.append(level)
        try:
            page, total_hint, next_resume = api.member_enum(group_name, level, resume)
            selected_level = level
        except Exception as exc:
            error = _error_record(
                exc,
                operation=f"NetLocalGroupGetMembers({group_name!r}, level={level})",
            )
            if (
                error["category"] == "unsupported_information_level"
                and not pages
            ):
                warnings.append(
                    {
                        "category": "unsupported_information_level_fallback",
                        "group_name": group_name,
                        "attempted_level": level,
                        "message": "A lower member information level will be attempted.",
                        "error": error,
                    }
                )
                continue
            errors.append(error)
            break

        while True:
            observed_at = now_provider()
            if not isinstance(page, list):
                errors.append(
                    {
                        "category": "unexpected_provider_result",
                        "operation": "NetLocalGroupGetMembers",
                        "group_name": group_name,
                        "message": "The provider page was not a list.",
                    }
                )
                break
            for provider_record in page:
                members.append(
                    normalize_member(
                        provider_record,
                        information_level=level,
                        api=api,
                        observed_at_utc=observed_at,
                    )
                )
            pages.append(
                {
                    "information_level": level,
                    "entries_read": len(page),
                    "total_entries_hint": (
                        total_hint
                        if isinstance(total_hint, int) and not isinstance(total_hint, bool)
                        else None
                    ),
                    "resume_handle": next_resume,
                    "observed_at_utc": observed_at,
                    "observed_at_local": local_time_from_utc(observed_at),
                }
            )
            if not isinstance(next_resume, int) or isinstance(next_resume, bool):
                errors.append(
                    {
                        "category": "unexpected_provider_result",
                        "operation": "NetLocalGroupGetMembers",
                        "group_name": group_name,
                        "message": "The resume handle was not an integer.",
                    }
                )
                break
            if next_resume == 0:
                complete = True
                status = "success"
                break
            if next_resume in seen_resume or next_resume == resume:
                errors.append(
                    {
                        "category": "pagination_no_progress",
                        "operation": "NetLocalGroupGetMembers",
                        "group_name": group_name,
                        "resume_handle": next_resume,
                    }
                )
                break
            seen_resume.add(next_resume)
            resume = next_resume
            try:
                page, total_hint, next_resume = api.member_enum(
                    group_name, level, resume
                )
            except Exception as exc:
                errors.append(
                    _error_record(
                        exc,
                        operation=f"NetLocalGroupGetMembers({group_name!r}, continued page)",
                    )
                )
                break
        break

    if not complete and members:
        status = "partial"
    elif not complete and errors and all(
        item.get("category") == "unsupported_information_level"
        for item in errors
    ):
        status = "unsupported_information_level"
    elif not complete:
        status = "failed"
    return {
        "members": members,
        "information_levels_tried": levels_tried,
        "selected_level": selected_level,
        "pages": pages,
        "complete": complete,
        "status": status,
        "total_entries_hint": total_hint,
        "resume_handle": resume,
        "errors": errors,
        "warnings": warnings,
    }


def classify_builtin_group_sid(sid: str | None) -> dict[str, Any]:
    if sid is None:
        return {"status": "not_available", "classification": None, "rid": None}
    match = re.fullmatch(r"S-1-5-32-(\d+)", sid, flags=re.IGNORECASE)
    if match:
        return {
            "status": "classified",
            "classification": "built_in_alias",
            "rid": int(match.group(1)),
        }
    return {
        "status": "not_classified",
        "classification": None,
        "rid": None,
    }


def read_local_groups_supplemental(
    *,
    timeout_seconds: int = 20,
) -> dict[str, Any]:
    if sys.platform != "win32":
        return {
            "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
            "status": "unsupported",
            "groups": [],
            "error": "The optional Windows LocalAccounts provider is available only on Windows.",
        }
    try:
        completed = subprocess.run(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                POWERSHELL_LOCAL_GROUP_SCRIPT,
            ],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="strict",
            timeout=timeout_seconds,
            check=False,
            shell=False,
        )
    except (OSError, subprocess.TimeoutExpired, UnicodeError) as exc:
        return {
            "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
            "status": "failed",
            "groups": [],
            "error": _error_record(exc, operation="Get-LocalGroup"),
        }
    if completed.returncode != 0:
        return {
            "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
            "status": "failed",
            "groups": [],
            "error": {
                "category": "provider_failure",
                "operation": "Get-LocalGroup",
                "return_code": completed.returncode,
                "message": completed.stderr.strip() or "PowerShell provider failed.",
            },
        }
    try:
        raw_groups = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        return {
            "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
            "status": "failed",
            "groups": [],
            "error": {
                "category": "invalid_provider_json",
                "operation": "Get-LocalGroup",
                "message": str(exc),
            },
        }
    if not isinstance(raw_groups, list):
        raw_groups = [raw_groups] if isinstance(raw_groups, dict) else None
    if raw_groups is None or any(not isinstance(item, dict) for item in raw_groups):
        return {
            "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
            "status": "failed",
            "groups": [],
            "error": {
                "category": "unexpected_provider_result",
                "operation": "Get-LocalGroup",
                "message": "Expected a JSON array of group property objects.",
            },
        }

    groups: list[dict[str, Any]] = []
    provider_errors: list[dict[str, Any]] = []
    for item in raw_groups:
        name = item.get("name")
        if not isinstance(name, str) or not name:
            provider_errors.append(
                {
                    "category": "unexpected_provider_record",
                    "operation": "Get-LocalGroup",
                    "message": "A supplemental group record had no usable name.",
                }
            )
            continue
        description = item.get("description")
        if not isinstance(description, str):
            description = None
        sid_value = item.get("sid")
        sid = sid_value if isinstance(sid_value, str) and sid_value else None
        observed_at = utc_now()
        groups.append(
            {
                "group_name": name,
                "description": description,
                "group_sid": sid,
                "group_sid_source": "Get-LocalGroup.SID",
                "group_sid_type": {
                    "value": None,
                    "label": "local_security_group_provider_object",
                },
                "builtin_classification": classify_builtin_group_sid(sid),
                "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
                "information_level": "selected properties: Name, Description, SID",
                "observed_at_utc": observed_at,
                "observed_at_local": local_time_from_utc(observed_at),
            }
        )
    return {
        "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
        "status": "partial" if provider_errors else "success",
        "groups": groups,
        "error": provider_errors or None,
    }


def _compare_group_names(
    primary: list[dict[str, Any]], supplemental: list[dict[str, Any]]
) -> dict[str, Any]:
    def name_set(records: list[dict[str, Any]]) -> set[str]:
        return {
            record["group_name"].casefold()
            for record in records
            if isinstance(record.get("group_name"), str)
        }

    primary_names = name_set(primary)
    supplemental_names = name_set(supplemental)
    primary_by_key = {
        record["group_name"].casefold(): record["group_name"]
        for record in primary
        if isinstance(record.get("group_name"), str)
    }
    supplemental_by_key = {
        record["group_name"].casefold(): record["group_name"]
        for record in supplemental
        if isinstance(record.get("group_name"), str)
    }
    matching = primary_names & supplemental_names
    return {
        "status": "match" if primary_names == supplemental_names else "mismatch",
        "comparison_method": "case-insensitive group-name set comparison only; records are not merged or deduplicated",
        "matching_name_count": len(matching),
        "netapi_only_names": sorted(primary_by_key[key] for key in primary_names - supplemental_names),
        "get_local_group_only_names": sorted(
            supplemental_by_key[key] for key in supplemental_names - primary_names
        ),
    }


def _sanitize_supplemental_groups(
    value: Any,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    groups: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    if not isinstance(value, list):
        return [], [
            {
                "category": "unexpected_provider_result",
                "operation": "Get-LocalGroup",
                "message": "Supplemental group records were not a list.",
            }
        ]
    for index, record in enumerate(value):
        if not isinstance(record, dict):
            errors.append(
                {
                    "category": "unexpected_provider_record",
                    "operation": "Get-LocalGroup",
                    "record_index": index,
                }
            )
            continue
        name = record.get("group_name")
        if not isinstance(name, str) or not name:
            errors.append(
                {
                    "category": "unexpected_provider_record",
                    "operation": "Get-LocalGroup",
                    "record_index": index,
                    "message": "Supplemental group had no usable name.",
                }
            )
            continue
        description = record.get("description")
        sid = record.get("group_sid")
        groups.append(
            {
                "group_name": name,
                "description": description if isinstance(description, str) else None,
                "group_sid": sid if isinstance(sid, str) else None,
                "group_sid_source": (
                    "Get-LocalGroup.SID"
                    if isinstance(record.get("group_sid_source"), str)
                    else None
                ),
                "group_sid_type": {
                    "value": None,
                    "label": "local_security_group_provider_object",
                },
                "builtin_classification": classify_builtin_group_sid(
                    sid if isinstance(sid, str) else None
                ),
                "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
                "information_level": "selected properties: Name, Description, SID",
                "observed_at_utc": (
                    record.get("observed_at_utc")
                    if isinstance(record.get("observed_at_utc"), str)
                    else None
                ),
                "observed_at_local": (
                    local_time_from_utc(record["observed_at_utc"])
                    if isinstance(record.get("observed_at_utc"), str)
                    else None
                ),
            }
        )
    return groups, errors


def build_inventory(
    *,
    api: Any,
    scope_provider: Callable[[], dict[str, Any]] = _scope_result,
    supplemental_provider: Callable[[], dict[str, Any]] = read_local_groups_supplemental,
    now_provider: Callable[[], str] = utc_now,
) -> dict[str, Any]:
    started = now_provider()
    errors: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []
    try:
        computer_name = api.computer_name()
    except Exception as exc:
        computer_name = None
        errors.append(_error_record(exc, operation="get_local_computer_name"))
    try:
        scope = scope_provider()
    except Exception as exc:
        scope = {
            "status": "failed",
            "product_type": None,
            "classification": "scope_unverified",
            "error": _error_record(exc, operation="check_local_scope"),
        }
    if scope.get("status") != "success":
        if scope.get("error"):
            errors.append(
                {
                    "category": "local_scope_unsupported_or_unverified",
                    "detail": scope["error"],
                }
            )
        ended = now_provider()
        return {
            "artifact_id": ARTIFACT_ID,
            "local_time_basis": LOCAL_TIME_BASIS,
            "collection_started_at_utc": started,
            "collection_started_at_local": local_time_from_utc(started),
            "collection_ended_at_utc": ended,
            "collection_ended_at_local": local_time_from_utc(ended),
            "scope": {
                "target": "local computer only",
                "computer_name": computer_name,
                "computer_role": scope,
                "account_database": "local SAM; domain-controller group databases are out of scope",
            },
            "status": "failed",
            "providers": [],
            "group_enumeration_complete": False,
            "group_count": 0,
            "observed_group_count": 0,
            "complete_group_count": None,
            "groups": [],
            "supplemental_group_validation": {
                "provider": "not_run",
                "status": "not_run",
                "groups": [],
                "error": None,
            },
            "group_set_comparison": {
                "status": "not_compared",
                "reason": "Local scope was unsupported or could not be verified.",
            },
            "errors": errors,
            "warnings": warnings,
            "limitations": [
                "No remote system or domain-controller group database was queried.",
                "Collection did not start because local-account scope could not be established.",
            ],
        }

    enumeration = enumerate_local_groups(api, now_provider=now_provider)
    errors.extend(enumeration["errors"])
    warnings.extend(enumeration["warnings"])
    groups = enumeration["groups"]
    for group in groups:
        name = group["group_name"]
        try:
            info = api.group_get_info(name, GROUP_INFO_LEVEL)
            group["metadata_information_level"] = GROUP_INFO_LEVEL
            if not isinstance(info, dict):
                raise TypeError("NetLocalGroupGetInfo returned a non-mapping result.")
            group["metadata_status"] = "available"
            comment = info.get("comment")
            if isinstance(comment, str):
                group["description"] = comment
            elif comment is None:
                group["metadata_status"] = "unavailable"
            else:
                group["errors"].append(
                    {
                        "category": "unexpected_provider_field",
                        "operation": "NetLocalGroupGetInfo",
                        "field": "comment",
                        "message": "The group comment was not a string.",
                    }
                )
                group["metadata_status"] = "partial"
        except Exception as exc:
            error = _error_record(
                exc,
                operation=f"NetLocalGroupGetInfo({name!r}, level={GROUP_INFO_LEVEL})",
            )
            group["errors"].append(error)
            group["metadata_status"] = error["category"]
        member_result = enumerate_group_members(
            api, name, now_provider=now_provider
        )
        group["members"] = member_result["members"]
        group["member_enumeration"] = {
            "information_levels_tried": member_result["information_levels_tried"],
            "selected_level": member_result["selected_level"],
            "pages": member_result["pages"],
            "status": member_result["status"],
            "complete": member_result["complete"],
            "total_entries_hint": member_result["total_entries_hint"],
            "resume_handle": member_result["resume_handle"],
        }
        group["membership_complete"] = member_result["complete"]
        group["membership_status"] = member_result["status"]
        group["observed_member_count"] = len(member_result["members"])
        group["direct_member_count"] = (
            len(member_result["members"]) if member_result["complete"] else None
        )
        group["errors"].extend(member_result["errors"])
        for member in member_result["members"]:
            if member["errors"]:
                group["errors"].extend(
                    {
                        "category": "member_field_error",
                        "member_sid": member["sid"],
                        "detail": item,
                    }
                    for item in member["errors"]
                )
        warnings.extend(member_result["warnings"])
        if group["errors"]:
            errors.extend(
                {
                    "category": "group_record_error",
                    "group_name": name,
                    "detail": item,
                }
                for item in group["errors"]
            )

    try:
        supplemental = supplemental_provider()
    except Exception as exc:
        supplemental = {
            "provider": "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup",
            "status": "failed",
            "groups": [],
            "error": _error_record(exc, operation="Get-LocalGroup"),
        }
    supplemental_groups, supplemental_record_errors = _sanitize_supplemental_groups(
        supplemental.get("groups", [])
    )
    warnings.extend(supplemental_record_errors)
    if supplemental.get("status") == "success":
        comparison = _compare_group_names(groups, supplemental_groups)
        if comparison["status"] == "mismatch":
            errors.append(
                {
                    "category": "provider_group_set_mismatch",
                    "message": "NetAPI and Get-LocalGroup returned different group-name sets; provider records remain separate.",
                    "netapi_only_count": len(comparison["netapi_only_names"]),
                    "get_local_group_only_count": len(comparison["get_local_group_only_names"]),
                }
            )
    else:
        comparison = {
            "status": "not_compared",
            "reason": supplemental.get("error") or "Optional provider unavailable.",
        }
        if supplemental.get("error"):
            errors.append(
                {
                    "category": "supplemental_provider_failure",
                    "provider": supplemental.get("provider"),
                    "detail": supplemental["error"],
                }
            )
        warnings.append(
            {
                "category": "supplemental_provider_unavailable",
                "provider": supplemental.get("provider"),
                "detail": supplemental.get("error"),
            }
        )

    if enumeration["status"] == "failed" and not groups:
        status = "failed"
    elif (
        not enumeration["complete"]
        or not groups
        or comparison["status"] == "mismatch"
        or supplemental.get("status") != "success"
        or any(group["errors"] for group in groups)
    ):
        status = "partial"
    else:
        status = "success"
    ended = now_provider()
    return {
        "artifact_id": ARTIFACT_ID,
        "local_time_basis": LOCAL_TIME_BASIS,
        "collection_started_at_utc": started,
        "collection_started_at_local": local_time_from_utc(started),
        "collection_ended_at_utc": ended,
        "collection_ended_at_local": local_time_from_utc(ended),
        "scope": {
            "target": "local computer only",
            "computer_name": computer_name,
            "computer_role": scope,
            "account_database": "local SAM; domain-controller group databases are out of scope",
        },
        "status": status,
        "providers": [
            {
                "name": "pywin32 win32net.NetLocalGroupEnum",
                "role": "primary local-group enumeration",
                "information_levels_tried": enumeration["levels_tried"],
                "selected_information_level": enumeration["selected_level"],
                "pages": enumeration["pages"],
                "status": enumeration["status"],
                "complete": enumeration["complete"],
                "total_entries_hint": enumeration["total_entries_hint"],
                "resume_handle": enumeration["resume_handle"],
            },
            {
                "name": "pywin32 win32net.NetLocalGroupGetInfo",
                "role": "group comment query",
                "information_level": GROUP_INFO_LEVEL,
            },
            {
                "name": "pywin32 win32net.NetLocalGroupGetMembers",
                "role": "direct local-group member enumeration",
                "information_levels_preferred": list(MEMBER_LEVELS),
                "sid_resolution": "no account-name/SID lookup; provider-returned names and SIDs are preserved",
            },
            {
                "name": supplemental.get(
                    "provider", "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup"
                ),
                "role": "independent group metadata/SID validation; not merged into NetAPI records",
                "status": supplemental.get("status", "failed"),
                "group_count": len(supplemental_groups),
                "error": supplemental.get("error"),
            },
        ],
        "group_enumeration_complete": enumeration["complete"],
        "group_count": len(groups),
        "observed_group_count": len(groups),
        "complete_group_count": len(groups) if enumeration["complete"] else None,
        "groups": groups,
        "supplemental_group_validation": {
            "provider": supplemental.get(
                "provider", "PowerShell Microsoft.PowerShell.LocalAccounts Get-LocalGroup"
            ),
            "status": supplemental.get("status", "failed"),
            "groups": supplemental_groups,
            "error": supplemental.get("error"),
        },
        "group_set_comparison": comparison,
        "errors": errors,
        "warnings": warnings,
        "limitations": [
            "Only direct membership returned by NetLocalGroupGetMembers is collected; nested groups are not expanded.",
            "No LookupAccountName, LookupAccountSid, domain controller, trusted-domain, or external name-resolution query is performed.",
            "NetAPI local-group information does not expose a group SID; Get-LocalGroup SID records are preserved separately and are not joined by display name.",
            "Provider name-resolution may be incomplete; member SIDs and SID-use values are retained when available.",
            "Group membership can change during collection; this is an observation, not an atomic snapshot.",
        ],
    }


def _format_json(value: Any, indent: int = 0) -> str:
    prefix = " " * indent
    if isinstance(value, dict):
        if not value:
            return "{}"
        entries = [
            f"{' ' * (indent + 2)}{json.dumps(key, ensure_ascii=False)}: "
            f"{_format_json(item, indent + 2)}"
            for key, item in value.items()
        ]
        return "{\n" + ",\n".join(entries) + "\n" + prefix + "}"
    if isinstance(value, list):
        if not value:
            return "[]"
        record_list = all(isinstance(item, dict) for item in value)
        separator = ",\n\n" if record_list else ",\n"
        entries = [
            " " * (indent + 2) + _format_json(item, indent + 2)
            for item in value
        ]
        return "[\n" + separator.join(entries) + "\n" + prefix + "]"
    return json.dumps(value, ensure_ascii=False)


def _write_json(path: Path, document: dict[str, Any], overwrite: bool) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = (_format_json(document) + "\n").encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if overwrite:
            os.replace(temporary, path)
        else:
            os.link(temporary, path)
            temporary.unlink()
    except BaseException:
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass
        raise


def _default_output_path(directory: Path = DEFAULT_OUTPUT_DIRECTORY) -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S_%fZ")
    return directory / f"Local Groups-{stamp}.json"


def collect_local_groups(
    output_path: str | os.PathLike[str],
    *,
    overwrite: bool = False,
    api: Any | None = None,
    scope_provider: Callable[[], dict[str, Any]] = _scope_result,
    supplemental_provider: Callable[[], dict[str, Any]] = read_local_groups_supplemental,
    now_provider: Callable[[], str] = utc_now,
) -> dict[str, Any]:
    path = Path(output_path).expanduser().resolve()
    if path.exists() and path.is_dir():
        path = _default_output_path(path)
    if path.exists() and not overwrite:
        raise FileExistsError(f"Refusing to overwrite existing JSON output: {path}")
    if api is None:
        api = PyWin32NetApi()
    result = build_inventory(
        api=api,
        scope_provider=scope_provider,
        supplemental_provider=supplemental_provider,
        now_provider=now_provider,
    )
    result["output_path"] = str(path)
    _write_json(path, result, overwrite)
    return result


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only inventory of local Windows groups and direct members."
    )
    parser.add_argument(
        "--output",
        help="Destination JSON file or existing folder. If omitted, prompts or uses the A41 folder.",
    )
    parser.add_argument(
        "--overwrite",
        action="store_true",
        help="Allow replacing an existing JSON output file.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(sys.argv[1:] if argv is None else argv)
    if args.output:
        output_path = Path(args.output.strip().strip('"'))
    elif sys.stdin.isatty():
        try:
            default = _default_output_path()
            response = input(
                f"Output JSON file or existing folder (press Enter for {default}): "
            ).strip().strip('"')
        except (EOFError, KeyboardInterrupt) as exc:
            print(f"A41 collection was not started: {exc}", file=sys.stderr)
            return EXIT_FAILURE
        output_path = Path(response) if response else default
    else:
        output_path = _default_output_path()
    try:
        result = collect_local_groups(output_path, overwrite=args.overwrite)
    except Exception as exc:
        print(f"A41 collection failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return EXIT_FAILURE
    print(
        f"A41 collection {result['status']}: {result['group_count']} NetAPI groups; "
        f"JSON: {result['output_path']}"
    )
    return {
        "success": EXIT_SUCCESS,
        "partial": EXIT_PARTIAL,
        "failed": EXIT_FAILURE,
    }.get(result["status"], EXIT_FAILURE)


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
