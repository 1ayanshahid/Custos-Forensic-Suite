#!/usr/bin/env python3
"""Read-only inventory of live local Background Intelligent Transfer Service jobs."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import winreg
from pathlib import Path
from typing import Any

ARTIFACT_ID = "A84"
OUTPUT_NAMES = ("bits_transfer_jobs.json", "bits_transfer_jobs_readable.txt")
POWERSHELL_TIMEOUT = 180
BITS_SIZE_UNKNOWN = (1 << 64) - 1
STATE_NAMES = {
    0: "Queued",
    1: "Connecting",
    2: "Transferring",
    3: "Suspended",
    4: "Error",
    5: "TransientError",
    6: "Transferred",
    7: "Acknowledged",
    8: "Cancelled",
}
TYPE_NAMES = {0: "Download", 1: "Upload", 2: "UploadReply"}
PRIORITY_NAMES = {0: "Foreground", 1: "High", 2: "Normal", 3: "Low"}
PROXY_NAMES = {0: "Preconfig", 1: "NoProxy", 2: "Override", 3: "Autodetect"}
JOB_PROPERTIES = (
    "JobId",
    "DisplayName",
    "Description",
    "OwnerAccount",
    "OwnerSID",
    "TransferType",
    "JobState",
    "Priority",
    "FilesTotal",
    "FilesTransferred",
    "BytesTotal",
    "BytesTransferred",
    "CreationTime",
    "ModificationTime",
    "TransferCompletionTime",
    "ErrorCode",
    "ErrorContext",
    "ErrorDescription",
    "ErrorContextDescription",
    "ErrorCount",
    "MinimumRetryDelay",
    "NoProgressTimeout",
    "RetryInterval",
    "ProxyUsage",
    "ProxyList",
    "ProxyBypassList",
    "NotifyFlags",
    "NotifyCmdLine",
    "NotifyCmdLineParameters",
    "FileList",
    "ReplyFileName",
    "ReplyUrl",
)
FILE_PROPERTIES = (
    "RemoteName",
    "LocalName",
    "BytesTotal",
    "BytesTransferred",
    "IsCompleted",
    "FileIndex",
    "FileRanges",
)
SECRET_PROPERTY_NAMES = {
    "Credentials",
    "ProxyCredentials",
    "Authentication",
    "Password",
    "Token",
    "PrivateKey",
}
SECRET_TEXT_PATTERN = re.compile(
    r"(?i)\b(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|authorization)"
    r"(\s*[:=]\s*)([^\s;,]+)"
)
URL_CREDENTIALS_PATTERN = re.compile(r"(?i)(://)[^/@\s]+:[^/@\s]+@")


POWERSHELL_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$started = [DateTimeOffset]::UtcNow.ToString('o')
$account = [Security.Principal.WindowsIdentity]::GetCurrent()
$os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
$bitsService = Get-Service -Name BITS -ErrorAction SilentlyContinue
$module = Get-Module -ListAvailable -Name BitsTransfer |
    Sort-Object Version -Descending | Select-Object -First 1

function Read-Field($Object, [string]$Name) {
    if ($Name -in @('Credentials', 'ProxyCredentials', 'Authentication', 'Password', 'Token', 'PrivateKey')) {
        return @{ status = 'excluded_secret'; value = $null; error = $null }
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -eq $property) {
        return @{ status = 'unsupported'; value = $null; error = $null }
    }
    try {
        $value = $property.Value
        return @{ status = 'available'; value = $value; error = $null }
    } catch {
        return @{ status = 'query_failed'; value = $null; error = $_.Exception.Message; error_code = $_.Exception.HResult }
    }
}

function New-FailedJobRecord($Job, $ErrorMessage, $ErrorCode) {
    $id = Read-Field $Job 'JobId'
    $availableNames = @($Job.PSObject.Properties | ForEach-Object { $_.Name })
    return [pscustomobject]@{
        provider_fields = @{ JobId = $id.value }
        field_status = @{ JobId = @{ status = $id.status; error = $id.error; error_code = $id.error_code } }
        available_provider_property_names = $availableNames
        files_status = @{ status = 'not_queried'; error = $null }
        files = @()
        errors = @(@{ type = 'job_enrichment_failed'; message = $ErrorMessage; error_code = $ErrorCode })
        observed_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    }
}

function New-JobRecord($Job) {
    $fields = [ordered]@{}
    $statuses = [ordered]@{}
    foreach ($name in @(
        'JobId','DisplayName','Description','OwnerAccount','OwnerSID','TransferType',
        'JobState','Priority','FilesTotal','FilesTransferred','BytesTotal',
        'BytesTransferred','CreationTime','ModificationTime','TransferCompletionTime',
        'ErrorCode','ErrorContext','ErrorDescription','ErrorContextDescription',
        'ErrorCount','MinimumRetryDelay','NoProgressTimeout','RetryInterval',
        'ProxyUsage','ProxyList','ProxyBypassList','NotifyFlags','NotifyCmdLine',
        'NotifyCmdLineParameters','ReplyFileName','ReplyUrl'
    )) {
        $item = Read-Field $Job $name
        $fields[$name] = $item.value
        $statuses[$name] = @{ status = $item.status; error = $item.error; error_code = $item.error_code }
    }
    $extensionFields = [ordered]@{}
    $extensionStatuses = [ordered]@{}
    foreach ($name in @(
        'HttpMethod','Dynamic','TransferPolicy','ACLFlags','SecurityFlags',
        'RetryTimeout','MaxDownloadTime','TransientErrorCount','ErrorCondition',
        'InternalErrorCode'
    )) {
        $item = Read-Field $Job $name
        $extensionFields[$name] = $item.value
        $extensionStatuses[$name] = @{ status = $item.status; error = $item.error; error_code = $item.error_code }
    }
    $fileList = Read-Field $Job 'FileList'
    $files = @()
    $fileErrors = @()
    $fileListStatus = $fileList.status
    $fileListError = $fileList.error
    if ($fileList.status -eq 'available') {
        try {
            foreach ($file in @($fileList.value)) {
                $fileFields = [ordered]@{}
                $fileStatuses = [ordered]@{}
                foreach ($name in @('RemoteName','LocalName','BytesTotal','BytesTransferred','IsCompleted','FileIndex','FileRanges')) {
                    $item = Read-Field $file $name
                    $fileFields[$name] = $item.value
                    $fileStatuses[$name] = @{ status = $item.status; error = $item.error; error_code = $item.error_code }
                }
                $files += [pscustomobject]@{
                    provider_fields = $fileFields
                    field_status = $fileStatuses
                }
            }
        } catch {
            $fileListStatus = 'query_failed'
            $fileListError = $_.Exception.Message
            $fileErrors += @{ type = 'file_list_query_failed'; message = $_.Exception.Message; error_code = $_.Exception.HResult }
        }
    } else {
        $fileErrors += @{ type = 'file_list_' + $fileList.status; message = $fileList.error; error_code = $fileList.error_code }
    }
    $availableNames = @($Job.PSObject.Properties | ForEach-Object { $_.Name })
    return [pscustomobject]@{
        provider_fields = $fields
        provider_specific_properties = $extensionFields
        provider_specific_property_status = $extensionStatuses
        field_status = $statuses
        available_provider_property_names = $availableNames
        files_status = @{ status = $fileListStatus; error = $fileListError; error_code = $fileList.error_code }
        files = @($files)
        errors = @($fileErrors)
        observed_at_utc = [DateTimeOffset]::UtcNow.ToString('o')
    }
}

$allUsersSucceeded = $false
$actualScope = 'unavailable'
$enumerationErrors = @()
$jobRecords = @()
$queryAttempts = @()
$providerStatus = if ($null -eq $module) { 'module_unavailable' } else { 'available' }
$serviceStatus = if ($null -eq $bitsService) { 'service_unavailable' } else { [string]$bitsService.Status }

if ($null -eq $module) {
    $enumerationErrors += @{ type = 'module_unavailable'; message = 'BitsTransfer PowerShell module was not found.' }
} elseif ($null -eq $bitsService) {
    $enumerationErrors += @{ type = 'service_unavailable'; message = 'BITS service was not found; no activation was attempted.' }
} elseif ([string]$bitsService.Status -ne 'Running') {
    $enumerationErrors += @{ type = 'service_not_running'; message = ('BITS service state is ' + [string]$bitsService.Status + '; no activation was attempted.') }
} else {
    try {
        $allJobs = @(Get-BitsTransfer -AllUsers -ErrorAction Stop)
        $allUsersSucceeded = $true
        $actualScope = 'all_users'
        $queryAttempts += @{ scope = 'all_users'; status = 'success'; job_count = $allJobs.Count }
        foreach ($job in $allJobs) {
            try { $jobRecords += New-JobRecord $job }
            catch { $jobRecords += New-FailedJobRecord $job $_.Exception.Message $_.Exception.HResult }
        }
    } catch {
        $enumerationErrors += @{ type = 'all_users_enumeration_failed'; message = $_.Exception.Message }
        $queryAttempts += @{ scope = 'all_users'; status = 'failed'; job_count = $null; error = $_.Exception.Message }
        try {
            $currentJobs = @(Get-BitsTransfer -ErrorAction Stop)
            $actualScope = 'current_user_fallback'
            $queryAttempts += @{ scope = 'current_user'; status = 'success'; job_count = $currentJobs.Count }
            foreach ($job in $currentJobs) {
                try { $jobRecords += New-JobRecord $job }
                catch { $jobRecords += New-FailedJobRecord $job $_.Exception.Message $_.Exception.HResult }
            }
        } catch {
            $actualScope = 'unavailable'
            $enumerationErrors += @{ type = 'current_user_enumeration_failed'; message = $_.Exception.Message }
            $queryAttempts += @{ scope = 'current_user'; status = 'failed'; job_count = $null; error = $_.Exception.Message }
        }
    }
}

$timezone = $null
try {
    $key = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\TimeZoneInformation' -Name TimeZoneKeyName -ErrorAction Stop
    $timezone = $key.TimeZoneKeyName
} catch {}
$ended = [DateTimeOffset]::UtcNow.ToString('o')
$payload = [ordered]@{
    provider = @{
        powershell_version = $PSVersionTable.PSVersion.ToString()
        bits_transfer_module_version = if ($null -ne $module) { $module.Version.ToString() } else { $null }
        bits_transfer_module_path = if ($null -ne $module) { $module.Path } else { $null }
        windows_caption = $os.Caption
        windows_version = $os.Version
        windows_build = $os.BuildNumber
        bits_service_state = $serviceStatus
        bits_module_status = $providerStatus
        all_users_enumeration_succeeded = $allUsersSucceeded
    }
    execution_context = @{
        account_name = $account.Name
        account_sid = if ($null -ne $account.User) { $account.User.Value } else { $null }
        is_administrator = ([Security.Principal.WindowsPrincipal]$account).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
        powershell_architecture = if ([Environment]::Is64BitProcess) { 'x64' } else { 'x86' }
    }
    local_time_zone = $timezone
    query_started_utc = $started
    query_ended_utc = $ended
    actual_scope = $actualScope
    query_attempts = @($queryAttempts)
    enumeration_errors = @($enumerationErrors)
    jobs = @($jobRecords)
}
$serializationWarnings = @()
$json = ConvertTo-Json -InputObject $payload -Depth 100 -Compress -ErrorAction Stop -WarningVariable serializationWarnings -WarningAction SilentlyContinue
if ($serializationWarnings.Count -gt 0) {
    [Console]::Error.WriteLine('BITS provider JSON serialization reported a depth/truncation warning.')
    exit 6
}
try { $null = ConvertFrom-Json -InputObject $json -ErrorAction Stop }
catch { [Console]::Error.WriteLine('BITS provider JSON validation failed.'); exit 5 }
[Console]::Out.WriteLine($json)
"""


class CollectionFailure(Exception):
    def __init__(self, kind: str, message: str, details: dict[str, Any] | None = None):
        super().__init__(message)
        self.kind = kind
        self.details = details or {}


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
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def local_now() -> str:
    return dt.datetime.now().astimezone().isoformat()


def local_timezone_identifier() -> str | None:
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
        ) as key:
            return winreg.QueryValueEx(key, "TimeZoneKeyName")[0]
    except OSError:
        tz = dt.datetime.now().astimezone().tzinfo
        return getattr(tz, "key", None)


def powershell_path() -> Path | None:
    windir = Path(os.environ.get("WINDIR", r"C:\Windows"))
    if os.environ.get("PROCESSOR_ARCHITEW6432"):
        candidate = windir / "Sysnative" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        if candidate.is_file():
            return candidate
    candidate = windir / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    return candidate if candidate.is_file() else None


def sanitize_text(value: Any) -> Any:
    if isinstance(value, str):
        value = URL_CREDENTIALS_PATTERN.sub(r"\1[REDACTED]@", value)
        return SECRET_TEXT_PATTERN.sub(r"\1\2[REDACTED]", value)
    if isinstance(value, list):
        return [sanitize_text(item) for item in value]
    if isinstance(value, dict):
        return {
            key: "[EXCLUDED]" if key in SECRET_PROPERTY_NAMES else sanitize_text(item)
            for key, item in value.items()
        }
    return value


def provider_probe() -> dict[str, Any]:
    if os.name != "nt":
        raise CollectionFailure("unsupported_platform", "A84 requires local Windows.")
    powershell = powershell_path()
    if powershell is None:
        raise CollectionFailure(
            "powershell_unavailable",
            "Windows PowerShell was not found at the system Windows PowerShell path.",
        )
    try:
        result = subprocess.run(
            [
                str(powershell),
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                POWERSHELL_SCRIPT,
            ],
            capture_output=True,
            timeout=POWERSHELL_TIMEOUT,
            check=False,
            shell=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = (exc.stdout or b"").decode("utf-8", errors="replace")
        stderr = (exc.stderr or b"").decode("utf-8", errors="replace")
        raise CollectionFailure(
            "provider_timeout",
            f"PowerShell BITS query exceeded {POWERSHELL_TIMEOUT} seconds.",
            {"captured_output_bytes": len(stdout.encode()) + len(stderr.encode())},
        ) from exc
    except OSError as exc:
        raise CollectionFailure("powershell_launch_failed", f"Could not launch PowerShell: {exc}") from exc
    stdout = result.stdout.decode("utf-8-sig", errors="replace")
    stderr = result.stderr.decode("utf-8-sig", errors="replace")
    if result.returncode != 0:
        raise CollectionFailure(
            "provider_query_failed",
            f"PowerShell BITS provider exited with code {result.returncode}.",
            {
                "return_code": result.returncode,
                "diagnostics": sanitize_text(stderr.strip()) or None,
            },
        )
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise CollectionFailure(
            "provider_invalid_json",
            f"PowerShell returned malformed JSON at line {exc.lineno}, column {exc.colno}.",
            {"diagnostics": sanitize_text(stderr.strip()) or None},
        ) from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("jobs"), list):
        raise CollectionFailure(
            "provider_invalid_schema",
            "PowerShell JSON did not contain the expected object and jobs array.",
        )
    if stderr.strip():
        payload["diagnostics"] = [sanitize_text(line) for line in stderr.splitlines() if line.strip()]
    return sanitize_text(payload)


def field_value(job: dict[str, Any], name: str) -> Any:
    return (job.get("provider_fields") or {}).get(name)


def readable_enum(value: Any, mapping: dict[int, str], known_names: set[str]) -> dict[str, Any]:
    if value is None:
        return {"raw": None, "name": None, "status": "unavailable"}
    if isinstance(value, bool):
        number = int(value)
    elif isinstance(value, int):
        number = value
    elif isinstance(value, str) and value.strip().isdigit():
        number = int(value.strip())
    else:
        name = str(value)
        clean_name = name.casefold()
        for prefix in ("bg_job_state_", "bg_job_type_", "bg_job_priority_", "bg_job_proxy_usage_"):
            if clean_name.startswith(prefix):
                clean_name = clean_name[len(prefix):]
                break
        canonical_name = re.sub(r"[_\-\s]", "", clean_name)
        resolved = next(
            (item for item in known_names if re.sub(r"[_\-\s]", "", item.casefold()) == canonical_name),
            None,
        )
        return {"raw": value, "name": resolved, "status": "available" if resolved else "unknown_value"}
    name = mapping.get(number)
    return {"raw": value, "name": name, "status": "available" if name else "unknown_value"}


def normalize_size(value: Any, field_status: str) -> dict[str, Any]:
    if field_status in {"unsupported", "unavailable"}:
        return {"raw": None, "bytes": None, "status": "unavailable"}
    if field_status == "query_failed":
        return {"raw": value, "bytes": None, "status": "query_failed"}
    if value is None:
        return {"raw": None, "bytes": None, "status": "empty" if field_status == "available" else "unavailable"}
    try:
        if isinstance(value, (bool, float)):
            raise ValueError("boolean or floating-point byte counts are not lossless")
        number = int(value)
    except (TypeError, ValueError):
        return {"raw": value, "bytes": None, "status": "normalization_failed"}
    if number in {-1, BITS_SIZE_UNKNOWN}:
        return {"raw": value, "bytes": None, "status": "unknown_total"}
    return {"raw": value, "bytes": number, "status": "available"}


def field_status(job: dict[str, Any], name: str) -> str:
    status = ((job.get("field_status") or {}).get(name) or {}).get("status", "unsupported")
    return "unavailable" if status == "unsupported" else status


def _normalized_field_statuses(statuses: dict[str, Any]) -> dict[str, dict[str, Any]]:
    normalized: dict[str, dict[str, Any]] = {}
    for name, details in statuses.items():
        status = details.get("status", "unsupported")
        normalized[name] = {
            **details,
            "status": "unavailable" if status == "unsupported" else status,
            "provider_status": status,
        }
    return normalized


def _job_details_complete(job: dict[str, Any]) -> bool:
    statuses = [
        state.get("status", "unsupported")
        for state in job["field_status"].values()
    ]
    statuses.extend(
        state.get("status", "unsupported")
        for state in job["provider_specific_property_status"].values()
    )
    statuses.extend(
        state.get("status", "unsupported")
        for item in job["files"]
        for state in item["field_status"].values()
    )
    return (
        not job["errors"]
        and not job["normalization_warnings"]
        and all(status not in {"unsupported", "unavailable", "query_failed"} for status in statuses)
    )


def classify_provider_error(message: Any) -> str:
    text = str(message or "").casefold()
    if "access denied" in text or "access is denied" in text:
        return "access_denied"
    if any(phrase in text for phrase in (
        "job was not found",
        "job does not exist",
        "job no longer exists",
        "job has been deleted",
    )):
        return "job_disappeared"
    if "service is not available" in text or "service unavailable" in text:
        return "service_unavailable"
    return "query_failure"


def normalize_timestamp(
    value: Any,
    provider_status: str,
    *,
    completion_time: bool = False,
) -> dict[str, Any]:
    base = {"raw": value, "iso": None, "utc": None, "local": None}
    if provider_status in {"unsupported", "query_failed", "not_applicable"}:
        return {**base, "status": provider_status}
    if value is None or value == "":
        return {**base, "status": "empty" if provider_status == "available" else "unavailable"}
    raw = str(value)
    power_shell_date = re.fullmatch(r"/Date\((-?\d+)(?:[+-]\d{4})?\)/", raw)
    try:
        if power_shell_date:
            milliseconds = int(power_shell_date.group(1))
            epoch = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
            parsed = epoch + dt.timedelta(milliseconds=milliseconds)
        else:
            parsed = dt.datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except (OverflowError, TypeError, ValueError):
        return {**base, "status": "normalization_failed"}

    is_minimum = parsed.year == 1 and parsed.month == 1 and parsed.day == 1
    if is_minimum:
        return {
            **base,
            "status": "not_set" if completion_time else "sentinel",
            **({"completion_status": "not_completed"} if completion_time else {}),
        }

    if parsed.tzinfo is None:
        return {**base, "iso": parsed.isoformat(), "status": "available_without_offset"}
    utc_time = parsed.astimezone(dt.timezone.utc)
    local_time = utc_time.astimezone()
    return {
        **base,
        "iso": utc_time.isoformat().replace("+00:00", "Z"),
        "utc": utc_time.isoformat().replace("+00:00", "Z"),
        "local": local_time.isoformat(),
        "status": "available_with_offset",
    }


def normalize_owner_name(value: Any, provider_status: str) -> tuple[str | None, str]:
    if provider_status != "available":
        return None, provider_status
    if value is None or value == "":
        return None, "empty"
    if isinstance(value, str):
        return value, "available"
    if isinstance(value, dict):
        name = value.get("Value")
        if isinstance(name, str):
            return name, "available" if name else "empty"
    return None, "normalization_failed"


def normalize_notify_command(value: Any, provider_status: str) -> dict[str, Any]:
    result = {
        "command": None,
        "parameters": None,
        "status": provider_status,
        "provider_status": provider_status,
        "source": "NotifyCmdLine",
    }
    if provider_status != "available":
        return result
    if isinstance(value, (list, tuple)) and len(value) == 2:
        command, parameters = value
    elif isinstance(value, dict):
        keyed_values = {str(key).casefold(): item for key, item in value.items()}
        if "program" in keyed_values and "parameters" in keyed_values:
            command, parameters = keyed_values["program"], keyed_values["parameters"]
        else:
            return {**result, "status": "normalization_failed"}
    else:
        return {**result, "status": "normalization_failed"}
    if command is not None and not isinstance(command, str):
        return {**result, "status": "normalization_failed"}
    if parameters is not None and not isinstance(parameters, str):
        return {**result, "status": "normalization_failed"}
    status = "empty" if not command and not parameters else "available"
    return {**result, "command": command, "parameters": parameters, "status": status}


def normalize_job(raw_job: dict[str, Any]) -> dict[str, Any]:
    fields = raw_job.get("provider_fields") or {}
    statuses = raw_job.get("field_status") or {}
    raw_state = fields.get("JobState")
    raw_type = fields.get("TransferType")
    raw_priority = fields.get("Priority")
    raw_proxy = fields.get("ProxyUsage")
    state = readable_enum(raw_state, STATE_NAMES, set(STATE_NAMES.values()))
    job_type = readable_enum(raw_type, TYPE_NAMES, set(TYPE_NAMES.values()))
    priority = readable_enum(raw_priority, PRIORITY_NAMES, set(PRIORITY_NAMES.values()))
    proxy = readable_enum(raw_proxy, PROXY_NAMES, set(PROXY_NAMES.values()))
    owner_raw = fields.get("OwnerAccount")
    owner_sid = fields.get("OwnerSID") if field_status(raw_job, "OwnerSID") == "available" else None
    owner_name, owner_name_status = normalize_owner_name(owner_raw, field_status(raw_job, "OwnerAccount"))
    owner_sid_status = field_status(raw_job, "OwnerSID")
    if owner_sid is not None:
        owner_sid_status = "available"
    warnings: list[dict[str, Any]] = []
    if owner_name_status == "normalization_failed":
        warnings.append({
            "kind": "normalization_failed",
            "field": "OwnerAccount",
            "message": "OwnerAccount was returned but did not contain a readable string or documented Value string; the raw value is preserved in provider_fields.",
        })

    creation_time = normalize_timestamp(fields.get("CreationTime"), field_status(raw_job, "CreationTime"))
    modification_time = normalize_timestamp(fields.get("ModificationTime"), field_status(raw_job, "ModificationTime"))
    completion_time = normalize_timestamp(
        fields.get("TransferCompletionTime"),
        field_status(raw_job, "TransferCompletionTime"),
        completion_time=True,
    )
    if completion_time["status"] == "not_set" and state["name"] in {"Transferred", "Acknowledged"}:
        warnings.append({
            "kind": "completion_time_missing",
            "field": "TransferCompletionTime",
            "message": "The provider returned its unset completion-time sentinel although the reported job state is Transferred or Acknowledged; no completion timestamp was invented.",
        })
    for name, normalized_time in (
        ("CreationTime", creation_time),
        ("ModificationTime", modification_time),
        ("TransferCompletionTime", completion_time),
    ):
        if normalized_time["status"] == "normalization_failed":
            warnings.append({
                "kind": "normalization_failed",
                "field": name,
                "message": "The available provider timestamp could not be decoded; its original value is preserved.",
            })
        elif normalized_time["status"] == "available_without_offset":
            warnings.append({
                "kind": "timestamp_without_offset",
                "field": name,
                "message": "The timestamp has no timezone offset, so UTC and local values were not guessed.",
            })

    notify = normalize_notify_command(fields.get("NotifyCmdLine"), field_status(raw_job, "NotifyCmdLine"))
    if notify["status"] == "normalization_failed":
        warnings.append({
            "kind": "normalization_failed",
            "field": "NotifyCmdLine",
            "message": "NotifyCmdLine was available but was not a two-part Program/Parameters structure; the raw provider value is preserved.",
        })

    extension_fields = raw_job.get("provider_specific_properties") or {}
    extension_statuses = raw_job.get("provider_specific_property_status") or {}
    unverified_equivalents = (
        ("InternalErrorCode", "ErrorCode"),
        ("TransientErrorCount", "ErrorCount"),
        ("RetryTimeout", "NoProgressTimeout"),
        ("RetryInterval", "MinimumRetryDelay"),
    )
    observed_properties = {**fields, **extension_fields}
    for provider_property, standard_field in unverified_equivalents:
        if provider_property in observed_properties and field_status(raw_job, standard_field) == "unavailable":
            warnings.append({
                "kind": "provider_mapping_unverified",
                "field": standard_field,
                "provider_property": provider_property,
                "message": (
                    f"{provider_property} is exposed by this provider, but no verified Microsoft documentation "
                    f"establishes it as equivalent to {standard_field}; the standardized field remains unavailable "
                    "and the provider-specific value is preserved separately."
                ),
            })
    for name, status in extension_statuses.items():
        if status.get("status") == "query_failed":
            warnings.append({
                "kind": "provider_property_query_failed",
                "field": name,
                "message": status.get("error") or "Provider-specific property query failed; inspect its error_code.",
            })

    times = {
        "creation_time": creation_time,
        "modification_time": modification_time,
        "transfer_completion_time": completion_time,
        "meanings": {
            "creation_time": "BITS job creation time.",
            "modification_time": "BITS job last modified or bytes-transferred time.",
            "transfer_completion_time": "Time the job entered the Transferred state.",
        },
    }
    normalized_statuses = _normalized_field_statuses(statuses)
    normalized_extension_statuses = _normalized_field_statuses(extension_statuses)
    normalized_files_status = dict(raw_job.get("files_status") or {})
    file_list_status = normalized_files_status.get("status", "unsupported")
    if file_list_status == "unsupported":
        normalized_files_status["provider_status"] = file_list_status
        normalized_files_status["status"] = "unavailable"
    if job_type["name"] != "UploadReply":
        for name in ("ReplyFileName", "ReplyUrl"):
            provider_status = normalized_statuses.get(name, {}).get("provider_status", "unsupported")
            normalized_statuses[name] = {
                "status": "not_applicable",
                "provider_status": provider_status,
                "error": normalized_statuses.get(name, {}).get("error"),
            }
    if field_status(raw_job, "NotifyCmdLineParameters") == "unavailable" and notify["status"] in {"available", "empty"}:
        normalized_statuses["NotifyCmdLineParameters"] = {
            "status": "derived",
            "provider_status": "unsupported",
            "source": "NotifyCmdLine",
            "error": None,
        }
    files: list[dict[str, Any]] = []
    errors: list[dict[str, Any]] = []
    for raw_error in raw_job.get("errors") or []:
        if not isinstance(raw_error, dict):
            continue
        error_item = dict(raw_error)
        message = error_item.get("message")
        if str(error_item.get("type", "")).startswith("file_list_query_failed"):
            error_item["provider_error_type"] = error_item["type"]
            error_item["type"] = classify_provider_error(message)
        elif error_item.get("type") == "job_enrichment_failed":
            error_item["category"] = classify_provider_error(message)
        errors.append(error_item)
    for index, raw_file in enumerate(raw_job.get("files") or []):
        file_fields = raw_file.get("provider_fields") or {}
        file_statuses = raw_file.get("field_status") or {}
        normalized_file_statuses = _normalized_field_statuses(file_statuses)
        file_record = {
            "parent_job_id": fields.get("JobId"),
            "provider_record_index": index,
            "remote_name": file_fields.get("RemoteName"),
            "local_name": file_fields.get("LocalName"),
            "bytes_total": normalize_size(
                file_fields.get("BytesTotal"),
                (file_statuses.get("BytesTotal") or {}).get("status", "unsupported"),
            ),
            "bytes_transferred": normalize_size(
                file_fields.get("BytesTransferred"),
                (file_statuses.get("BytesTransferred") or {}).get("status", "unsupported"),
            ),
            "is_completed": file_fields.get("IsCompleted"),
            "file_ranges": file_fields.get("FileRanges"),
            "field_status": normalized_file_statuses,
            "provider_fields": file_fields,
            "observed_at_utc": raw_job.get("observed_at_utc"),
            "errors": [],
            "normalization_warnings": [],
        }
        for name, normalized_value in (
            ("BytesTotal", file_record["bytes_total"]),
            ("BytesTransferred", file_record["bytes_transferred"]),
        ):
            if normalized_value["status"] == "normalization_failed":
                warning = {
                    "kind": "normalization_failed",
                    "field": name,
                    "message": "The available byte count could not be normalized to an integer; the raw value is preserved.",
                }
                file_record["normalization_warnings"].append(warning)
                warnings.append({**warning, "file_index": index})
        files.append(file_record)
    for name, normalized_value in (
        ("BytesTotal", normalize_size(fields.get("BytesTotal"), field_status(raw_job, "BytesTotal"))),
        ("BytesTransferred", normalize_size(fields.get("BytesTransferred"), field_status(raw_job, "BytesTransferred"))),
    ):
        if normalized_value["status"] == "normalization_failed":
            warnings.append({
                "kind": "normalization_failed",
                "field": name,
                "message": "The available byte count could not be normalized to an integer; the raw value is preserved.",
            })
    for name, normalized_value in (("TransferType", job_type), ("JobState", state), ("Priority", priority)):
        if normalized_value["status"] == "unknown_value":
            warnings.append({
                "kind": "unknown_provider_value",
                "field": name,
                "message": "The raw provider enum value is preserved but has no verified readable mapping.",
            })
    has_file_error = any("file_list" in str(item.get("provider_error_type", item.get("type", ""))) for item in errors)
    if file_list_status not in {"available"} and not has_file_error:
        file_list_error = normalized_files_status.get("error")
        errors.append({
            "type": (
                classify_provider_error(file_list_error)
                if file_list_status == "query_failed"
                else f"file_list_{file_list_status}"
            ),
            "message": file_list_error or "The provider did not expose the file list.",
            "error_code": normalized_files_status.get("error_code"),
        })
    for name, state_value in statuses.items():
        if state_value.get("status") == "query_failed":
            message = state_value.get("error") or "Provider property query failed."
            errors.append({
                "type": classify_provider_error(message),
                "field": name,
                "message": message,
                "error_code": state_value.get("error_code"),
            })
    return {
        "job_id": fields.get("JobId"),
        "display_name": fields.get("DisplayName"),
        "description": fields.get("Description"),
        "owner": {
            "sid": owner_sid,
            "sid_status": owner_sid_status,
            "name": owner_name,
            "name_status": owner_name_status,
            "status": "available" if owner_sid or owner_name else "owner_unresolved",
        },
        "job_type": job_type,
        "state": state,
        "priority": priority,
        "progress": {
            "files_total": fields.get("FilesTotal"),
            "files_transferred": fields.get("FilesTransferred"),
            "bytes_total": normalize_size(fields.get("BytesTotal"), field_status(raw_job, "BytesTotal")),
            "bytes_transferred": normalize_size(fields.get("BytesTransferred"), field_status(raw_job, "BytesTransferred")),
            "observed_at_utc": raw_job.get("observed_at_utc"),
        },
        "times": times,
        "error": {
            "code": fields.get("ErrorCode"),
            "context": fields.get("ErrorContext"),
            "description": fields.get("ErrorDescription"),
            "context_description": fields.get("ErrorContextDescription"),
            "count": fields.get("ErrorCount"),
        },
        "configuration": {
            "minimum_retry_delay_seconds": fields.get("MinimumRetryDelay"),
            "no_progress_timeout_seconds": fields.get("NoProgressTimeout"),
            "retry_interval": fields.get("RetryInterval"),
            "proxy_usage": proxy,
            "proxy_list": fields.get("ProxyList"),
            "proxy_bypass_list": fields.get("ProxyBypassList"),
            "notification_flags": fields.get("NotifyFlags"),
            "notification_command": notify["command"],
            "notification_parameters": notify["parameters"],
            "notification_command_status": notify["status"],
            "notification_parameters_status": notify["status"],
            "upload_reply_file_name": fields.get("ReplyFileName"),
            "upload_reply_url": fields.get("ReplyUrl"),
        },
        "field_status": normalized_statuses,
        "available_provider_property_names": raw_job.get("available_provider_property_names", []),
        "provider_specific_properties": extension_fields,
        "provider_specific_property_status": normalized_extension_statuses,
        "files_status": normalized_files_status,
        "files": files,
        "errors": errors,
        "normalization_warnings": warnings,
        "observed_at_utc": raw_job.get("observed_at_utc"),
        "provider_fields": fields,
    }


def collect_live() -> dict[str, Any]:
    start_utc, start_local = utc_now(), local_now()
    errors: list[dict[str, Any]] = []
    payload: dict[str, Any] = {}
    try:
        payload = provider_probe()
    except CollectionFailure as exc:
        errors.append({"type": exc.kind, "message": str(exc), "details": exc.details or None})
    raw_jobs = payload.get("jobs", [])
    jobs = [normalize_job(job) for job in raw_jobs if isinstance(job, dict)]
    if len(jobs) != len(raw_jobs):
        errors.append({
            "type": "provider_job_record_malformed",
            "message": "One or more returned job records were not valid objects and could not be normalized.",
        })
    if payload.get("enumeration_errors"):
        for item in payload["enumeration_errors"]:
            if isinstance(item, dict):
                errors.append({**item, "category": classify_provider_error(item.get("message"))})
    for job in jobs:
        errors.extend(
            {
                "type": item.get("type", "job_error"),
                "job_id": job["job_id"],
                "field": item.get("field"),
                "message": item.get("message", "Job enrichment failed."),
                "error_code": item.get("error_code"),
                "category": item.get("category"),
                "provider_error_type": item.get("provider_error_type"),
            }
            for item in job["errors"]
        )

    actual_scope = payload.get("actual_scope", "unavailable")
    all_users_succeeded = bool((payload.get("provider") or {}).get("all_users_enumeration_succeeded"))
    query_attempts = payload.get("query_attempts", [])
    successful_query = any(item.get("status") == "success" for item in query_attempts)
    property_status_counts: dict[str, dict[str, int]] = {}
    for job in jobs:
        for name, item in job["field_status"].items():
            status_value = item.get("status", "unavailable")
            counts = property_status_counts.setdefault(name, {})
            counts[status_value] = counts.get(status_value, 0) + 1
        for name, item in job["provider_specific_property_status"].items():
            status_value = item.get("status", "unsupported")
            counts = property_status_counts.setdefault(f"provider.{name}", {})
            counts[status_value] = counts.get(status_value, 0) + 1
        for item in job["files"]:
            for name, value in item["field_status"].items():
                status_value = value.get("status", "unavailable")
                counts = property_status_counts.setdefault(f"file.{name}", {})
                counts[status_value] = counts.get(status_value, 0) + 1
    job_detail_results = [_job_details_complete(job) for job in jobs]
    record_details_complete = all(job_detail_results)
    if not payload:
        status = "failed"
    elif not successful_query:
        status = "failed"
    elif not all_users_succeeded or actual_scope != "all_users" or errors or not record_details_complete:
        status = "partial"
    else:
        status = "success"
    files_count = sum(len(job["files"]) for job in jobs)
    normalization_warnings = [
        {"job_id": job["job_id"], **warning}
        for job in jobs
        for warning in job["normalization_warnings"]
    ]
    return {
        "artifact_id": ARTIFACT_ID,
        "source_mode": "live local Windows BITS metadata",
        "host": {
            "name": platform.node(),
            "architecture": platform.machine(),
            "windows_caption": (payload.get("provider") or {}).get("windows_caption"),
            "windows_version": (payload.get("provider") or {}).get("windows_version"),
            "windows_build": (payload.get("provider") or {}).get("windows_build"),
        },
        "execution_context": payload.get("execution_context"),
        "enumeration": {
            "requested_scope": "all local users via Get-BitsTransfer -AllUsers",
            "actual_scope": actual_scope,
            "all_users_enumeration_succeeded": all_users_succeeded,
            "query_attempts": query_attempts,
            "provider_method": "Windows PowerShell BitsTransfer module; Get-BitsTransfer -AllUsers, current-user fallback only after all-user failure",
        },
        "collection_start_utc": start_utc,
        "collection_end_utc": utc_now(),
        "collection_start_local": start_local,
        "collection_end_local": local_now(),
        "local_time_zone": payload.get("local_time_zone") or local_timezone_identifier(),
        "provider": payload.get("provider"),
        "per_query_timestamps_utc": {
            "powershell_query_start": payload.get("query_started_utc"),
            "powershell_query_end": payload.get("query_ended_utc"),
        },
        "status": status,
        "enumeration_complete": bool(
            all_users_succeeded
            and actual_scope == "all_users"
            and successful_query
            and not (payload.get("enumeration_errors") or [])
        ),
        "record_details_complete": record_details_complete,
        "coverage": {
            "job_enumeration": {
                "status": "complete" if (
                    all_users_succeeded
                    and actual_scope == "all_users"
                    and successful_query
                    and not (payload.get("enumeration_errors") or [])
                ) else "partial" if successful_query else "failed",
                "complete": bool(
                    all_users_succeeded
                    and actual_scope == "all_users"
                    and successful_query
                    and not (payload.get("enumeration_errors") or [])
                ),
                "observed_jobs": len(jobs),
                "query_attempts": query_attempts,
            },
            "job_details": {
                "status": (
                    "not_applicable" if not jobs
                    else "complete" if record_details_complete
                    else "partial"
                ),
                "complete": record_details_complete,
                "jobs_with_complete_details": sum(job_detail_results),
                "jobs_with_incomplete_details": len(job_detail_results) - sum(job_detail_results),
            },
        },
        "field_availability": property_status_counts,
        "normalization_warnings": normalization_warnings,
        "counts": {
            "observed_job_records": len(jobs),
            "observed_file_records": files_count,
            "records_with_file_list_failure": sum(job["files_status"].get("status") != "available" for job in jobs),
        },
        "jobs": jobs,
        "errors": errors,
        "diagnostics": payload.get("diagnostics", []),
        "limitations": [
            "This is a live inventory of jobs exposed by the current BITS provider, not a historical record of all past transfers.",
            "Jobs removed from BITS may no longer be available through Get-BitsTransfer.",
            "Enumeration and job/file enrichment are not an atomic snapshot; jobs may progress, change, or disappear during collection.",
            "AllUsers requires appropriate administrator access; a current-user fallback is explicitly partial and is never presented as all-user coverage.",
            "BITS and PowerShell provider behavior is Windows-version dependent. BITS may be activated by provider queries when it is demand-started; A84 does not intentionally start the service and skips enumeration when the service is not already Running.",
            "A job, URL, byte count, or Transferred state does not establish that a transfer was historically completed, that destination content remains, or that downloaded content was executed or used.",
            "Owner information identifies a BITS account context, not necessarily the human who created or operated the job.",
            "Administrator access does not guarantee visibility of every job or property.",
            "Known explicit secret-bearing provider properties are excluded. Recognized credential-like text values are redacted; arbitrary descriptions, URLs, parameters, and configuration strings may still contain sensitive data.",
            "No BITS database recovery, deleted-job reconstruction, event-log acquisition, remote query, network probe, DNS lookup, transfer, or file-content access is performed.",
        ],
        "output_paths": [],
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Read-only inventory of local BITS transfer jobs.")
    parser.add_argument("--output-dir", type=non_empty_path, help="Destination directory for both report files.")
    parser.add_argument("--overwrite", action="store_true", help="Replace the standard output files.")
    return parser.parse_args(argv)


def non_empty_path(value: str) -> Path:
    if not value.strip():
        raise argparse.ArgumentTypeError("output directory cannot be empty")
    return Path(value)


def unique_output_paths(folder: Path, overwrite: bool) -> tuple[Path, Path]:
    if overwrite:
        return tuple(folder / name for name in OUTPUT_NAMES)  # type: ignore[return-value]
    base = tuple(folder / name for name in OUTPUT_NAMES)
    if not any(path.exists() for path in base):
        return base  # type: ignore[return-value]
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    suffix = ""
    index = 0
    while True:
        candidate = (
            folder / f"bits_transfer_jobs_{stamp}{suffix}.json",
            folder / f"bits_transfer_jobs_readable_{stamp}{suffix}.txt",
        )
        if not any(path.exists() for path in candidate):
            return candidate
        index += 1
        suffix = f"_{index}"


def render_json(report: dict[str, Any]) -> str:
    jobs = report["jobs"]
    document = dict(report)
    document["jobs"] = []
    text = json.dumps(document, ensure_ascii=False, indent=2, allow_nan=False)
    if jobs:
        records = [json.dumps(job, ensure_ascii=False, indent=2, allow_nan=False) for job in jobs]
        insertion = ",\n\n".join("    " + item.replace("\n", "\n    ") for item in records)
        text = text.replace('"jobs": []', '"jobs": [\n' + insertion + "\n  ]")
    return text + "\n"


def json_for_display(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)


def render_readable(report: dict[str, Any]) -> str:
    lines = [
        "Custos Forensic Suite - A84 BITS Transfer Jobs",
        f"Status: {report['status']}",
        f"Enumeration complete: {report['enumeration_complete']}",
        f"Record details complete: {report['record_details_complete']}",
        f"Job enumeration coverage: {json_for_display(report['coverage']['job_enumeration'])}",
        f"Job-detail coverage: {json_for_display(report['coverage']['job_details'])}",
        f"Source mode: {report['source_mode']}",
        f"Host: {report['host']['name']} ({report['host']['architecture']})",
        f"Windows: {report['host']['windows_caption'] or 'unavailable'}; version={report['host']['windows_version'] or 'unavailable'}; build={report['host']['windows_build'] or 'unavailable'}",
        f"Execution context: {json_for_display(report['execution_context'])}",
        f"Requested scope: {report['enumeration']['requested_scope']}",
        f"Actual scope: {report['enumeration']['actual_scope']}",
        f"All-user enumeration succeeded: {report['enumeration']['all_users_enumeration_succeeded']}",
        f"Provider method: {report['enumeration']['provider_method']}",
        f"Query attempts: {json_for_display(report['enumeration']['query_attempts'])}",
        f"Provider: {json_for_display(report['provider'])}",
        f"Collection start UTC/local: {report['collection_start_utc']} / {report['collection_start_local']}",
        f"Collection end UTC/local: {report['collection_end_utc']} / {report['collection_end_local']}",
        f"Local time zone: {report['local_time_zone'] or 'unavailable'}",
        f"Per-query UTC timestamps: {json_for_display(report['per_query_timestamps_utc'])}",
        f"Observed job records: {report['counts']['observed_job_records']}",
        f"Observed file records: {report['counts']['observed_file_records']}",
        f"Records with file-list failure: {report['counts']['records_with_file_list_failure']}",
        f"Field availability: {json_for_display(report['field_availability'])}",
        f"Normalization warnings: {json_for_display(report['normalization_warnings'])}",
        f"Errors: {json_for_display(report['errors'])}",
        f"Diagnostics: {json_for_display(report['diagnostics'])}",
        f"Limitations: {json_for_display(report['limitations'])}",
        "BITS job records:",
    ]
    for index, job in enumerate(report["jobs"], 1):
        lines.extend([
            "",
            f"Job record {index}",
            f"  Job ID: {job['job_id'] if job['job_id'] is not None else 'unavailable'}",
            f"  Display name: {job['display_name'] if job['display_name'] is not None else 'unavailable'}",
            f"  Description: {job['description'] if job['description'] is not None else 'unavailable'}",
            f"  Owner: {json_for_display(job['owner'])}",
            f"  Type (raw/readable): {json_for_display(job['job_type'])}",
            f"  State (raw/readable): {json_for_display(job['state'])}",
            f"  Priority (raw/readable): {json_for_display(job['priority'])}",
            f"  Progress: {json_for_display(job['progress'])}",
            f"  BITS times: {json_for_display(job['times'])}",
            f"  Error information: {json_for_display(job['error'])}",
            f"  Transfer configuration: {json_for_display(job['configuration'])}",
            f"  Provider-specific properties (unmapped): {json_for_display(job['provider_specific_properties'])}",
            f"  Provider-specific property status: {json_for_display(job['provider_specific_property_status'])}",
            f"  Field status: {json_for_display(job['field_status'])}",
            f"  Normalization warnings: {json_for_display(job['normalization_warnings'])}",
            f"  Available provider properties: {json_for_display(job['available_provider_property_names'])}",
            f"  File-list status: {json_for_display(job['files_status'])}",
            f"  Errors: {json_for_display(job['errors'])}",
            f"  Observation time UTC: {job['observed_at_utc']}",
            f"  Associated files: {len(job['files'])}",
        ])
        for file_index, item in enumerate(job["files"], 1):
            lines.extend([
                f"  File {file_index}",
                f"    Parent job ID: {item['parent_job_id']}",
                f"    Provider record/index: {item['provider_record_index']}",
                f"    Remote name: {item['remote_name'] if item['remote_name'] is not None else 'unavailable'}",
                f"    Local name: {item['local_name'] if item['local_name'] is not None else 'unavailable'}",
                f"    Bytes total: {json_for_display(item['bytes_total'])}",
                f"    Bytes transferred: {json_for_display(item['bytes_transferred'])}",
                f"    Completion indicator: {item['is_completed'] if item['is_completed'] is not None else 'unavailable'}",
                f"    File ranges: {json_for_display(item['file_ranges'])}",
                f"    Field status: {json_for_display(item['field_status'])}",
                f"    Original provider fields: {json_for_display(item['provider_fields'])}",
                f"    Normalization warnings: {json_for_display(item['normalization_warnings'])}",
                f"    Errors: {json_for_display(item['errors'])}",
                f"    Observation time UTC: {item['observed_at_utc']}",
            ])
        lines.extend([
            f"  Original provider fields: {json_for_display(job['provider_fields'])}",
            "  " + "-" * 76,
        ])
    lines.extend([
        "",
        f"Output paths: {json_for_display(report['output_paths'])}",
        "",
    ])
    return "\n".join(lines)


def write_outputs(report: dict[str, Any], output_dir: Path, overwrite: bool) -> tuple[Path, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    if not output_dir.is_dir():
        raise OSError(f"Output destination is not a directory: {output_dir}")
    while True:
        json_path, text_path = unique_output_paths(output_dir, overwrite)
        report["output_paths"] = [str(json_path), str(text_path)]
        json_text = render_json(report)
        readable_text = render_readable(report)
        if overwrite:
            staged: list[Path] = []
            try:
                for content in (json_text, readable_text):
                    with tempfile.NamedTemporaryFile(
                        mode="w",
                        encoding="utf-8",
                        newline="\n",
                        prefix=".xx01-stage-",
                        suffix=".tmp",
                        dir=output_dir,
                        delete=False,
                    ) as stream:
                        staged.append(Path(stream.name))
                        stream.write(content)
                os.replace(staged[0], json_path)
                os.replace(staged[1], text_path)
                return json_path, text_path
            except OSError:
                for path in staged:
                    try:
                        path.unlink()
                    except OSError:
                        pass
                raise
        created: list[Path] = []
        try:
            with json_path.open("x", encoding="utf-8", newline="\n") as stream:
                created.append(json_path)
                stream.write(json_text)
            with text_path.open("x", encoding="utf-8", newline="\n") as stream:
                created.append(text_path)
                stream.write(readable_text)
            return json_path, text_path
        except FileExistsError:
            for path in created:
                try:
                    path.unlink()
                except OSError:
                    pass
            if overwrite:
                raise
        except OSError:
            for path in created:
                try:
                    path.unlink()
                except OSError:
                    pass
            raise


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    artifact_dir = Path(__file__).resolve().parent
    output_dir = (args.output_dir or artifact_dir).expanduser()
    if not output_dir.is_absolute():
        output_dir = Path.cwd() / output_dir
    try:
        report = collect_live()
        paths = write_outputs(report, output_dir, args.overwrite)
    except OSError as exc:
        print(f"A84 output failure: {exc}", file=sys.stderr)
        return 2
    print(f"A84 status: {report['status']}")
    print(f"Observed job/file records: {report['counts']['observed_job_records']}/{report['counts']['observed_file_records']}")
    print(f"JSON: {paths[0]}")
    print(f"Readable report: {paths[1]}")
    for error in report["errors"]:
        print(f"{error['type']}: {error['message']}", file=sys.stderr)
    return {"success": 0, "partial": 1, "failed": 2}[report["status"]]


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
