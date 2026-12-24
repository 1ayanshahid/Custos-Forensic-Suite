from __future__ import annotations

import base64
import hashlib
import json
import math
import os
import platform
import re
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


SCHEMA_VERSION = "2.0"
TOOL_NAME = "Custos Forensic Suite"
TOOL_VERSION = "3.7"
_MISSING = object()

_METADATA_FIELDS = (
    "tool_name",
    "tool_version",
    "artifact_id",
    "artifact_name",
    "output_type",
    "case_reference",
    "acquisition_run_id",
    "collector_run_id",
    "profile",
    "computer_name",
    "source",
)
_COLLECTION_FIELDS = (
    "started_at_utc",
    "ended_at_utc",
    "started_at_local",
    "ended_at_local",
    "time_zone_id",
    "time_zone_id_source",
    "time_zone_id_error",
    "clock_adjusted",
    "status",
)
_INTEGRITY_FIELDS = (
    "hash_algorithm",
    "generated_at_utc",
    "file_count",
    "files",
)
_INTEGRITY_FILE_FIELDS = (
    "file_name",
    "relative_path",
    "size_bytes",
    "sha256",
    "hashed_at_utc",
    "verification_status",
    "verification_method",
    "source_hash",
    "destination_hash",
    "source_copy_hash_match",
)
_DIAGNOSTIC_FIELDS = ("errors", "warnings", "limitations")
_COLLECTION_ALIASES = {
    "collection_started_at_utc": "started_at_utc",
    "collection_ended_at_utc": "ended_at_utc",
    "collection_started_at_local": "started_at_local",
    "collection_ended_at_local": "ended_at_local",
    "collection_time_zone_id": "time_zone_id",
    "collection_time_zone_id_source": "time_zone_id_source",
    "collection_time_zone_id_error": "time_zone_id_error",
    "collection_clock_adjusted": "clock_adjusted",
    "collection_start_utc": "started_at_utc",
    "collection_end_utc": "ended_at_utc",
    "collection_completed_at_utc": "ended_at_utc",
    "completed_at_utc": "ended_at_utc",
    "collection_end_local": "ended_at_local",
    "collection_completed_at_local": "ended_at_local",
    "completed_at_local": "ended_at_local",
}
_PARENT_ACQUISITION_RUN_ID_ARTIFACTS = frozenset({"A08"})
_COLLECTOR_RUN_ID_ARTIFACTS = frozenset({"A07", "A14", "A20", "A22", "A29", "A39"})
_STATUS_MAP = {
    "success": "success",
    "successful": "success",
    "succeeded": "success",
    "collected": "success",
    "completed": "success",
    "source_available_empty": "success",
    "collected_empty": "success",
    "parsed": "success",
    "empty": "success",
    "no_evidence_found": "success",
    "partial": "partial",
    "failed": "failed",
    "error": "failed",
    "source_unavailable": "failed",
    "acquisition_failed": "failed",
    "skipped": "skipped",
    "cancelled": "cancelled",
    "canceled": "cancelled",
}

_UTC_COMPLETION_ARTIFACTS = frozenset(
    {
        "A08",
        "A09",
        "A10",
        "A11",
        "A12",
        "A15",
        "A19",
        "A28",
        "A32",
        "A33",
        "A34",
        "A35",
        "A36",
        "A49",
        "A50",
        "A56",
        "A73",
    }
)

_ISO_TIMESTAMP = re.compile(
    r"^(?P<date>\d{4}-\d{2}-\d{2})[Tt ]"
    r"(?P<time>\d{2}:\d{2}:\d{2})(?P<fraction>\.\d+)?"
    r"(?P<offset>Z|z|[+-]\d{2}(?::?\d{2})?)$"
)


def _copy_mapping(value: Mapping[str, Any] | None, label: str) -> dict[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise TypeError(f"{label} must be a mapping or None.")
    copied: dict[str, Any] = {}
    seen_keys: set[str] = set()
    for key, item in value.items():
        normalized = _json_key_text(key)
        if normalized in seen_keys:
            raise ValueError(f"colliding JSON keys after string conversion: {normalized!r}")
        seen_keys.add(normalized)
        copied[key] = item
    return copied


def _ordered_section(
    fields: tuple[str, ...],
    values: Mapping[str, Any] | None,
    defaults: Mapping[str, Any],
    label: str,
) -> dict[str, Any]:
    supplied = _copy_mapping(values, label)
    result = {field: supplied.pop(field, defaults.get(field)) for field in fields}
    result.update(supplied)
    return result


def _store_legacy_run_id(metadata: dict[str, Any], value: Any) -> None:
    for key in ("legacy_run_id", "legacy_source_run_id"):
        if key not in metadata or metadata[key] == value:
            metadata[key] = value
            return
    suffix = 2
    while (
        f"legacy_source_run_id_{suffix}" in metadata
        and metadata[f"legacy_source_run_id_{suffix}"] != value
    ):
        suffix += 1
    metadata[f"legacy_source_run_id_{suffix}"] = value


def build_metadata(metadata: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return ordered V2 metadata, leaving unavailable runtime values null."""
    supplied = _copy_mapping(metadata, "metadata")
    run_reference = os.environ.get("CUSTOS_ACQUISITION_RUN_REFERENCE")
    if run_reference:
        supplied["acquisition_run_id"] = run_reference
    runtime_defaults = {
        "tool_name": TOOL_NAME,
        "tool_version": os.environ.get("CUSTOS_TOOL_VERSION") or TOOL_VERSION,
        "case_reference": os.environ.get("CUSTOS_CASE_REFERENCE"),
        "acquisition_run_id": os.environ.get("CUSTOS_RUN_ID"),
        "profile": os.environ.get("CUSTOS_ACQUISITION_PROFILE"),
        "computer_name": (
            os.environ.get("CUSTOS_SOURCE_COMPUTER")
            or os.environ.get("COMPUTERNAME")
            or platform.node()
            or None
        ),
    }
    result = {}
    for field in _METADATA_FIELDS:
        value = supplied.pop(field, runtime_defaults.get(field))
        if (value is None or value == "") and field in runtime_defaults:
            value = runtime_defaults[field]
        result[field] = value
    result.update(supplied)
    return result


def normalize_collection_status(value: Any) -> str | None:
    """Normalize confirmed common status equivalents; return None if ambiguous."""
    if not isinstance(value, str):
        return None
    return _STATUS_MAP.get(value.strip().casefold())


def _status_from_value(value: Any) -> tuple[str | None, Any]:
    normalized = normalize_collection_status(value)
    return normalized, value


def _source_has_usable_evidence(source: Mapping[str, Any]) -> bool:
    for key in (
        "records",
        "entries",
        "accounts",
        "profiles",
        "directories",
        "files",
        "items",
        "outputs",
        "values",
        "results",
        "parsed_files",
        "data",
    ):
        value = source.get(key)
        if isinstance(value, (list, tuple, set, dict)) and value:
            return True
    for key in (
        "count",
        "record_count",
        "file_count",
        "entry_count",
        "account_count",
        "profile_count",
        "directory_count",
        "files_acquired",
        "files_verified_hash_match",
    ):
        value = source.get(key)
        if isinstance(value, (int, float)) and not isinstance(value, bool) and value > 0:
            return True
    return False


def _legacy_collection_status(source: Mapping[str, Any]) -> tuple[str | None, Any]:
    for key in (
        "status",
        "collection_status",
        "outcome",
        "overall_status",
        "result",
        "source_status",
        "Status",
    ):
        if key in source:
            normalized, original = _status_from_value(source[key])
            if normalized is not None:
                return normalized, original

    sources = source.get("sources")
    if isinstance(sources, Mapping):
        source_rows = [
            value
            for value in sources.values()
            if isinstance(value, Mapping)
        ]
        source_statuses = [
            value.get("status")
            for value in source_rows
        ]
        if source_statuses:
            normalized = [
                normalize_collection_status(value)
                for value in source_statuses
            ]
            if any(value == "cancelled" for value in normalized):
                return "cancelled", None
            if any(value == "skipped" for value in normalized):
                return "skipped", None
            if any(value is None for value in normalized):
                return None, None
            mandatory_failure = any(
                normalized[index] == "failed"
                and (
                    row.get("required") is True
                    or row.get("mandatory") is True
                )
                for index, row in enumerate(source_rows)
            )
            if mandatory_failure:
                return "failed", None
            evidence = any(
                _source_has_usable_evidence(row)
                for row in source_rows
            )
            if any(value == "partial" for value in normalized):
                return "partial", None
            if any(value == "failed" for value in normalized):
                if evidence:
                    return "partial", None
                return "failed", None
            if all(value == "success" for value in normalized):
                return "success", None

    parsed_files = source.get("parsed_files")
    if isinstance(parsed_files, list) and parsed_files:
        statuses = [
            normalize_collection_status(item.get("status"))
            for item in parsed_files
            if isinstance(item, Mapping)
        ]
        if statuses and all(value == "success" for value in statuses):
            malformed_count = source.get("malformed_record_count")
            if isinstance(malformed_count, int) and malformed_count > 0:
                return "partial", "PARSED"
            return "success", "PARSED"

    return None, None


def _legacy_collection_timing(
    source: Mapping[str, Any],
    artifact_id: str,
) -> dict[str, Any]:
    result: dict[str, Any] = {}
    if artifact_id == "A01":
        timestamps = source.get("timestamps")
        if isinstance(timestamps, Mapping):
            for key, target in (
                ("wrapper_start_utc", "started_at_utc"),
                ("wrapper_start_local", "started_at_local"),
                ("wrapper_end_utc", "ended_at_utc"),
                ("wrapper_end_local", "ended_at_local"),
            ):
                value = timestamps.get(key)
                if isinstance(value, str) and value:
                    result[target] = value
    if artifact_id == "A20" and isinstance(source.get("finished_utc"), str):
        result["ended_at_utc"] = source["finished_utc"]
    if artifact_id == "A22" and isinstance(source.get("completed_utc"), str):
        result["ended_at_utc"] = source["completed_utc"]
    if artifact_id == "A07" and isinstance(source.get("collected_utc"), str):
        result["ended_at_utc"] = source["collected_utc"]
    if artifact_id == "A29" and isinstance(source.get("completed_utc"), str):
        result["ended_at_utc"] = source["completed_utc"]
    if artifact_id == "A39" and isinstance(source.get("completed_utc"), str):
        result["ended_at_utc"] = source["completed_utc"]
    if artifact_id == "A86" and isinstance(source.get("end_utc"), str):
        result["ended_at_utc"] = source["end_utc"]
    if (
        artifact_id in _UTC_COMPLETION_ARTIFACTS
        and isinstance(source.get("utc"), str)
    ):
        result["ended_at_utc"] = source["utc"]
    return result


def _canonical_timestamp_text(value: str) -> tuple[datetime, str]:
    match = _ISO_TIMESTAMP.fullmatch(value)
    if match is None:
        raise ValueError("Timestamp must be an ISO 8601 value with an explicit UTC offset.")
    parts = match.groupdict()
    offset = parts["offset"]
    if offset.casefold() == "z":
        normalized_offset = "+00:00"
    elif len(offset) == 3:
        normalized_offset = offset + ":00"
    elif len(offset) == 5 and ":" not in offset:
        normalized_offset = offset[:3] + ":" + offset[3:]
    else:
        normalized_offset = offset
    base = f"{parts['date']}T{parts['time']}{normalized_offset}"
    try:
        parsed = datetime.fromisoformat(base)
    except ValueError as exc:
        raise ValueError("Timestamp is not a valid ISO 8601 date and time.") from exc
    if parsed.utcoffset() is None:
        raise ValueError("Timestamp must have an explicit UTC offset.")
    fraction = parts["fraction"] or ""
    return parsed, fraction


def format_utc_timestamp(value: datetime | str | None) -> str | None:
    """Format an aware timestamp as UTC Z, preserving fractional-second precision."""
    if value is None:
        return None
    if isinstance(value, str):
        parsed, fraction = _canonical_timestamp_text(value)
        utc = parsed.astimezone(timezone.utc)
        return utc.strftime("%Y-%m-%dT%H:%M:%S") + fraction + "Z"
    if not isinstance(value, datetime):
        raise TypeError("Timestamp must be an aware datetime, ISO 8601 string, or None.")
    if value.utcoffset() is None:
        raise ValueError("Naive timestamps cannot be assumed to be UTC.")
    return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def format_local_timestamp(value: datetime | str | None) -> str | None:
    """Format an aware timestamp with its actual numeric offset."""
    if value is None:
        return None
    if isinstance(value, str):
        parsed, fraction = _canonical_timestamp_text(value)
        match = _ISO_TIMESTAMP.fullmatch(value)
        assert match is not None
        offset = match.group("offset")
        if offset.casefold() == "z":
            offset = "+00:00"
        elif len(offset) == 3:
            offset += ":00"
        elif len(offset) == 5 and ":" not in offset:
            offset = offset[:3] + ":" + offset[3:]
        return parsed.strftime("%Y-%m-%dT%H:%M:%S") + fraction + offset
    if not isinstance(value, datetime):
        raise TypeError("Timestamp must be an aware datetime, ISO 8601 string, or None.")
    if value.utcoffset() is None:
        raise ValueError("Naive timestamps cannot be formatted as local time.")
    return value.isoformat()


def _format_local_from_utc(
    value: Any,
    local_timezone: Any | None = None,
) -> str:
    if not isinstance(value, str):
        raise TypeError("UTC timestamp must be a string.")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("UTC timestamp must have an explicit offset.")
    local = (
        parsed.astimezone(local_timezone)
        if local_timezone is not None
        else datetime.fromtimestamp(parsed.timestamp()).astimezone()
    )
    return local.isoformat(timespec="microseconds")


def _local_timezone_details() -> tuple[str | None, str | None, str | None]:
    source = r"HKLM\SYSTEM\CurrentControlSet\Control\TimeZoneInformation\TimeZoneKeyName"
    if os.name != "nt":
        return None, source, "Windows timezone registry is unavailable on this platform."
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Control\TimeZoneInformation",
            0,
            winreg.KEY_READ,
        ) as key:
            value = winreg.QueryValueEx(key, "TimeZoneKeyName")[0]
        if isinstance(value, str) and value:
            return value, source, None
        return None, source, "TimeZoneKeyName is empty or malformed."
    except (ImportError, OSError) as exc:
        return None, source, f"{type(exc).__name__}: {exc}"


def _runtime_collection_metadata() -> dict[str, Any]:
    started_at = os.environ.get("CUSTOS_COLLECTOR_STARTED_AT_UTC")
    ended_at = os.environ.get("CUSTOS_COLLECTOR_ENDED_AT_UTC")
    started = None
    ended = None
    try:
        if started_at:
            started = datetime.fromisoformat(started_at.replace("Z", "+00:00"))
            if started.tzinfo is None or started.utcoffset() is None:
                started = None
        if ended_at:
            ended = datetime.fromisoformat(ended_at.replace("Z", "+00:00"))
            if ended.tzinfo is None or ended.utcoffset() is None:
                ended = None
    except ValueError:
        started = None
        ended = None
    timezone_id, timezone_source, timezone_error = _local_timezone_details()
    return {
        "started_at_utc": format_utc_timestamp(started) if started else None,
        "ended_at_utc": format_utc_timestamp(ended) if ended else None,
        "started_at_local": (
            datetime.fromtimestamp(started.timestamp()).astimezone().isoformat(
                timespec="microseconds"
            )
            if started
            else None
        ),
        "ended_at_local": (
            datetime.fromtimestamp(ended.timestamp()).astimezone().isoformat(
                timespec="microseconds"
            )
            if ended
            else None
        ),
        "time_zone_id": timezone_id,
        "time_zone_id_source": timezone_source if timezone_id else None,
        "time_zone_id_error": timezone_error,
    }


def build_collection_metadata(
    collection: Mapping[str, Any] | None = None,
    *,
    use_runtime_defaults: bool = True,
) -> dict[str, Any]:
    """Build collection metadata, translating known legacy field names."""
    supplied = _copy_mapping(collection, "collection")
    for old_name, new_name in _COLLECTION_ALIASES.items():
        if old_name not in supplied:
            continue
        old_value = supplied.pop(old_name)
        if new_name in supplied and supplied[new_name] != old_value:
            raise ValueError(f"Conflicting collection fields: {old_name} and {new_name}.")
        supplied.setdefault(new_name, old_value)

    has_status = "status" in supplied
    raw_status = supplied.pop("status", None)
    if "collection_status" in supplied:
        legacy_status = supplied.pop("collection_status")
        if has_status and legacy_status != raw_status:
            raise ValueError("Conflicting collection status fields.")
        if not has_status:
            raw_status = legacy_status
    normalized_status = normalize_collection_status(raw_status)
    supplied["status"] = normalized_status
    if raw_status is not None and (
        normalized_status is None or raw_status != normalized_status
    ):
        supplied.setdefault("original_status", raw_status)

    runtime = (
        _runtime_collection_metadata()
        if use_runtime_defaults
        else {
            field: None
            for field in (
                "started_at_utc",
                "ended_at_utc",
                "started_at_local",
                "ended_at_local",
                "time_zone_id",
                "time_zone_id_source",
                "time_zone_id_error",
            )
        }
    )
    for field in (
        "started_at_utc",
        "ended_at_utc",
        "time_zone_id",
        "time_zone_id_source",
        "time_zone_id_error",
    ):
        if supplied.get(field) in (None, ""):
            supplied[field] = runtime[field]

    for utc_field, local_field in (
        ("started_at_utc", "started_at_local"),
        ("ended_at_utc", "ended_at_local"),
    ):
        if supplied.get(local_field) in (None, ""):
            if supplied.get(utc_field):
                supplied[local_field] = _format_local_from_utc(
                    supplied[utc_field]
                )
            else:
                supplied[local_field] = runtime[local_field]

    result = {field: supplied.pop(field, None) for field in _COLLECTION_FIELDS}
    for field in ("started_at_utc", "ended_at_utc"):
        result[field] = format_utc_timestamp(result[field])
    for field in ("started_at_local", "ended_at_local"):
        result[field] = format_local_timestamp(result[field])
    result.update(supplied)
    return result


def build_diagnostics(diagnostics: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Return ordered diagnostics defaults and preserve caller-supplied additions."""
    return _ordered_section(
        _DIAGNOSTIC_FIELDS,
        diagnostics,
        {"errors": [], "warnings": [], "limitations": []},
        "diagnostics",
    )


def build_artifact_document(
    data: Any = _MISSING,
    *,
    metadata: Mapping[str, Any] | None = None,
    collection: Mapping[str, Any] | None = None,
    diagnostics: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Wrap supplied artifact data in the ordered Custos JSON V2 document shape."""
    return {
        "document_type": "artifact_data",
        "metadata": build_metadata(metadata),
        "collection": build_collection_metadata(collection),
        "data": {} if data is _MISSING else data,
        "diagnostics": build_diagnostics(diagnostics),
    }


def build_legacy_artifact_document(
    legacy_document: Any,
    *,
    artifact_id: str,
    artifact_name: str,
    output_type: str,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Wrap one legacy collector report while retaining its original report fields."""
    if isinstance(legacy_document, Mapping):
        source = _copy_mapping(legacy_document, "legacy report")
    elif isinstance(legacy_document, (list, tuple)):
        source = {"records": legacy_document}
    else:
        source = {"value": legacy_document}

    metadata_sources = {
        "schema_version": "source_schema_version",
        "source_computer": "computer_name",
        "artifact": "legacy_artifact",
        "application_version": "tool_version",
    }
    metadata_names = set(_METADATA_FIELDS) | {
        "application_version",
        "collector",
        "collector_version",
        "legacy_run_id",
        "legacy_source_run_id",
        "legacy_acquisition_run_id",
        "legacy_collector_run_id",
        "legacy_metadata_run_id",
    }
    collection_names = (
        set(_COLLECTION_FIELDS)
        | set(_COLLECTION_ALIASES)
        | {"collection_status", "original_status"}
    )
    diagnostic_names = set(_DIAGNOSTIC_FIELDS)
    metadata_values: dict[str, Any] = {}
    data: dict[Any, Any] = {}
    legacy_run_id = source.pop("run_id", _MISSING)

    for key, value in source.items():
        if key in metadata_sources or key in metadata_names:
            target = metadata_sources.get(key, key)
            if target in metadata_values and metadata_values[target] != value:
                metadata_values[f"legacy_{key}"] = value
            else:
                metadata_values[target] = value
        elif key in collection_names or key in diagnostic_names:
            continue
        else:
            data[key] = value

    derived_status, derived_original = _legacy_collection_status(source)
    derived_timing = _legacy_collection_timing(source, artifact_id)
    collection_values = {
        key: value
        for key, value in source.items()
        if key in collection_names
    }
    for key, value in derived_timing.items():
        collection_values.setdefault(key, value)
    if collection_values.get("status") in (None, ""):
        if "collection_status" in collection_values:
            collection_values["status"] = collection_values["collection_status"]
        elif derived_status is not None:
            collection_values["status"] = derived_status
            if derived_original is not None:
                collection_values["original_status"] = derived_original
    try:
        collection = build_collection_metadata(collection_values)
    except (TypeError, ValueError):
        data.update(collection_values)
        collection = build_collection_metadata(use_runtime_defaults=False)

    supplied_metadata = _copy_mapping(metadata, "metadata")
    if "run_id" in supplied_metadata:
        supplied_run_id = supplied_metadata.pop("run_id")
        if "legacy_run_id" not in supplied_metadata:
            supplied_metadata["legacy_run_id"] = supplied_run_id
        elif supplied_metadata["legacy_run_id"] != supplied_run_id:
            supplied_metadata["legacy_metadata_run_id"] = supplied_run_id
    for key, value in supplied_metadata.items():
        if key in metadata_values and metadata_values[key] != value:
            metadata_values.setdefault(f"legacy_{key}", metadata_values[key])
        metadata_values[key] = value
    for key, value in (
        ("artifact_id", artifact_id),
        ("artifact_name", artifact_name),
        ("output_type", output_type),
    ):
        if key in metadata_values and metadata_values[key] != value:
            metadata_values.setdefault(f"source_{key}", metadata_values[key])
        metadata_values[key] = value

    if legacy_run_id is not _MISSING:
        if artifact_id in _PARENT_ACQUISITION_RUN_ID_ARTIFACTS:
            target = "acquisition_run_id"
        elif artifact_id in _COLLECTOR_RUN_ID_ARTIFACTS:
            target = "collector_run_id"
        else:
            target = "legacy_run_id"
        current_value = metadata_values.get(target)
        if current_value is None or current_value == legacy_run_id:
            metadata_values[target] = legacy_run_id
        else:
            _store_legacy_run_id(metadata_values, legacy_run_id)

    diagnostics = {
        key: source[key]
        for key in _DIAGNOSTIC_FIELDS
        if key in source
    }
    return {
        "document_type": "artifact_data",
        "metadata": build_metadata(metadata_values),
        "collection": collection,
        "data": data,
        "diagnostics": build_diagnostics(diagnostics),
    }


def build_integrity_file_entry(
    entry: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Add nullable standard fields without interpreting verification results."""
    return _ordered_section(
        _INTEGRITY_FILE_FIELDS,
        entry,
        {field: None for field in _INTEGRITY_FILE_FIELDS},
        "integrity file entry",
    )


def build_integrity_document(
    integrity: Mapping[str, Any] | None = None,
    *,
    metadata: Mapping[str, Any] | None = None,
    collection: Mapping[str, Any] | None = None,
    diagnostics: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Wrap supplied integrity data without calculating hashes or assuming verification."""
    supplied = _copy_mapping(integrity, "integrity")
    files = supplied.pop("files", [])
    # Some collectors serialize this document directly without write_json_report.
    if isinstance(files, (list, tuple)):
        omit = {"verification_method", "source_hash", "destination_hash", "source_copy_hash_match"}
        files = [
            {key: value for key, value in entry.items() if key not in omit}
            if isinstance(entry, Mapping) else entry
            for entry in files
        ]
    if "file_count" in supplied:
        file_count = supplied.pop("file_count")
    else:
        try:
            file_count = len(files)
        except TypeError:
            file_count = None
    integrity_fields = {
        "hash_algorithm": supplied.pop("hash_algorithm", None),
        "generated_at_utc": format_utc_timestamp(supplied.pop("generated_at_utc", None)),
        "file_count": file_count,
        "files": files,
    }
    result_integrity = _ordered_section(
        _INTEGRITY_FIELDS,
        integrity_fields,
        {"hash_algorithm": None, "generated_at_utc": None, "file_count": 0, "files": []},
        "integrity",
    )
    result_integrity.update(supplied)
    return {
        "document_type": "integrity_report",
        "metadata": build_metadata(metadata),
        "collection": build_collection_metadata(collection),
        "integrity": result_integrity,
        "diagnostics": build_diagnostics(diagnostics),
    }


def build_legacy_integrity_document(
    legacy_report: Mapping[str, Any],
    *,
    artifact_id: str,
    artifact_name: str,
    metadata: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Convert a flat legacy integrity report without recalculating its evidence."""
    source = _copy_mapping(legacy_report, "legacy integrity report")
    nested_metadata = source.get("metadata")
    if metadata is None and isinstance(nested_metadata, Mapping):
        metadata = nested_metadata
    artifact_document = build_legacy_artifact_document(
        source,
        artifact_id=artifact_id,
        artifact_name=artifact_name,
        output_type="integrity",
        metadata=metadata,
    )
    integrity = artifact_document["data"]
    files = integrity.pop("files", _MISSING)
    if files is _MISSING:
        files = integrity.pop("outputs", [])
    if isinstance(files, list):
        normalized_files = []
        for file_entry in files:
            if not isinstance(file_entry, Mapping):
                normalized_files.append(file_entry)
                continue
            entry = _copy_mapping(file_entry, "legacy integrity file entry")
            path_value = entry.get("relative_path", entry.get("path"))
            if isinstance(path_value, str):
                if "file_name" not in entry:
                    entry["file_name"] = Path(path_value).name
                if (
                    "relative_path" not in entry
                    and not Path(path_value).is_absolute()
                ):
                    entry["relative_path"] = path_value
            if "hashed_at_utc" not in entry and "hash_timestamp_utc" in entry:
                entry["hashed_at_utc"] = entry["hash_timestamp_utc"]
            normalized_files.append(build_integrity_file_entry(entry))
        files = normalized_files
        calculated_file_count = len(files)
    else:
        integrity["legacy_files"] = files
        files = []
        calculated_file_count = 0

    hash_algorithm = integrity.pop("hash_algorithm", None)
    generated_at_utc = integrity.pop("generated_at_utc", None)
    file_count = integrity.pop("file_count", calculated_file_count)
    diagnostics = {
        key: artifact_document["diagnostics"][key]
        for key in _DIAGNOSTIC_FIELDS
        if key in artifact_document["diagnostics"]
    }
    nested_diagnostics = source.get("diagnostics")
    if isinstance(nested_diagnostics, Mapping):
        for key in _DIAGNOSTIC_FIELDS:
            if key not in source and key in nested_diagnostics:
                diagnostics[key] = nested_diagnostics[key]
    return build_integrity_document(
        {
            "hash_algorithm": hash_algorithm,
            "generated_at_utc": generated_at_utc,
            "file_count": file_count,
            "files": files,
            **integrity,
        },
        metadata=artifact_document["metadata"],
        collection=artifact_document["collection"],
        diagnostics=diagnostics,
    )


def _json_key_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("JSON object keys cannot be NaN or Infinity.")
        return json.dumps(value, allow_nan=False)
    raise TypeError(f"Unsupported JSON object key type: {type(value).__name__}.")


def _iter_json_chunks(
    value: Any,
    level: int,
    active_ids: set[int],
    consumed_iterators: set[int],
):
    if isinstance(value, os.PathLike):
        path_value = os.fspath(value)
        if not isinstance(path_value, str):
            raise TypeError("Filesystem paths in JSON reports must be strings.")
        yield from json.JSONEncoder(ensure_ascii=False, allow_nan=False).iterencode(
            path_value
        )
        return
    if isinstance(value, (bytes, bytearray, memoryview)):
        binary = memoryview(value)
        if not binary.c_contiguous:
            binary = memoryview(binary.tobytes())
        binary = binary.cast("B")
        yield "{\n"
        yield " " * ((level + 1) * 2)
        yield '"encoding": "base64",\n'
        yield " " * ((level + 1) * 2)
        yield f'"byte_length": {binary.nbytes},\n'
        yield " " * ((level + 1) * 2)
        yield '"value": "'
        chunk_size = 48 * 1024
        for offset in range(0, binary.nbytes, chunk_size):
            yield base64.b64encode(
                binary[offset : offset + chunk_size]
            ).decode("ascii")
        yield '"\n'
        yield " " * (level * 2)
        yield "}"
        return
    if value is None or isinstance(value, (str, bool, int)):
        yield from json.JSONEncoder(ensure_ascii=False, allow_nan=False).iterencode(value)
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("JSON values cannot be NaN or Infinity.")
        yield from json.JSONEncoder(ensure_ascii=False, allow_nan=False).iterencode(value)
        return
    if isinstance(value, dict):
        identity = id(value)
        if identity in active_ids:
            raise ValueError("Circular references are not supported in JSON reports.")
        active_ids.add(identity)
        try:
            seen_keys: set[str] = set()
            yield "{"
            first = True
            for key, item in value.items():
                normalized = _json_key_text(key)
                if normalized in seen_keys:
                    raise ValueError(f"colliding JSON keys after string conversion: {normalized!r}")
                seen_keys.add(normalized)
                if first:
                    yield "\n"
                    first = False
                else:
                    yield ",\n"
                yield " " * ((level + 1) * 2)
                yield json.dumps(normalized, ensure_ascii=False)
                yield ": "
                yield from _iter_json_chunks(item, level + 1, active_ids, consumed_iterators)
            if not first:
                yield "\n"
                yield " " * (level * 2)
            yield "}"
        finally:
            active_ids.remove(identity)
        return
    if isinstance(value, (list, tuple, Iterator)):
        identity = id(value)
        if identity in active_ids:
            raise ValueError("Circular references are not supported in JSON reports.")
        if isinstance(value, Iterator):
            if identity in consumed_iterators:
                raise ValueError("A JSON streaming iterator cannot be reused.")
            consumed_iterators.add(identity)
        active_ids.add(identity)
        try:
            yield "["
            first = True
            for item in value:
                if first:
                    yield "\n"
                    first = False
                else:
                    yield ",\n"
                yield " " * ((level + 1) * 2)
                yield from _iter_json_chunks(item, level + 1, active_ids, consumed_iterators)
            if not first:
                yield "\n"
                yield " " * (level * 2)
            yield "]"
        finally:
            active_ids.remove(identity)
        return
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable.")


def _write_stream(stream: Any, document: Any) -> None:
    for chunk in _iter_json_chunks(document, 0, set(), set()):
        stream.write(chunk)
    stream.write("\n")


def write_json_report(
    path: str | os.PathLike[str],
    document: Any,
    *,
    overwrite: bool = False,
    standardize_filename: bool = False,
    output_reference_paths: Iterable[tuple[str | int, ...]] = (),
) -> Path:
    """Stream a JSON document to UTF-8, replacing atomically when overwriting."""
    if isinstance(document, Mapping) and document.get("document_type") in {
        "artifact_data",
        "integrity_report",
    }:
        document = dict(document)
        document.pop("schema_version", None)
        if document["document_type"] == "integrity_report":
            integrity = document.get("integrity")
            if isinstance(integrity, Mapping) and isinstance(integrity.get("files"), (list, tuple)):
                omit = {"verification_method", "source_hash", "destination_hash", "source_copy_hash_match"}
                document["integrity"] = {
                    **integrity,
                    "files": [
                        {key: value for key, value in entry.items() if key not in omit}
                        if isinstance(entry, Mapping) else entry
                        for entry in integrity["files"]
                    ],
                }
        run_reference = os.environ.get("CUSTOS_ACQUISITION_RUN_REFERENCE")
        metadata = document.get("metadata")
        if run_reference and isinstance(metadata, Mapping):
            metadata = dict(metadata)
            metadata["acquisition_run_id"] = run_reference
            document["metadata"] = metadata
    target = Path(path)
    if standardize_filename:
        original_target = target
        target = standardize_output_path(original_target, document)
        if target != original_target:
            document = _rewrite_output_filename_references(
                document,
                output_reference_paths,
                str(original_target),
                str(target),
            )
    if not overwrite:
        created = False
        try:
            with target.open("x", encoding="utf-8", newline="\n") as stream:
                created = True
                _write_stream(stream, document)
        except BaseException:
            if created:
                try:
                    target.unlink()
                except FileNotFoundError:
                    pass
            raise
        return target

    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary_path = Path(stream.name)
            _write_stream(stream, document)
            stream.flush()
        os.replace(temporary_path, target)
        temporary_path = None
    finally:
        if temporary_path is not None:
            try:
                temporary_path.unlink()
            except FileNotFoundError:
                pass
    return target


def _filename_component(
    value: str,
    label: str,
    *,
    uppercase: bool = False,
    preserve_hyphens: bool = False,
    preserve_case: bool = False,
) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string.")
    characters = []
    for character in value.strip():
        if character.isalnum() or character == "_" or (
            preserve_hyphens and character == "-"
        ):
            characters.append(character)
        elif not characters or characters[-1] != "_":
            characters.append("_")
    component = "".join(characters).strip("._- ")
    if not component:
        raise ValueError(f"{label} does not contain any safe filename characters.")
    if uppercase:
        return component.upper()
    return component if preserve_case else component.casefold()


def _readable_filename_component(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{label} must be a non-empty string.")
    component = re.sub(r'[<>:"/\\|?*\x00-\x1f]', " ", value.strip())
    component = re.sub(r"\s+", " ", component).strip(" .")
    if not component or component in {".", ".."}:
        raise ValueError(f"{label} does not contain any safe filename characters.")
    return component


def _readable_output_type(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("output_type must be a non-empty string.")
    normalized = re.sub(r"[_\s]+", " ", value.strip()).casefold()
    if normalized in {"integrity", "integrity report", "hash timestamp report", "hash & timestamp report"}:
        return "Integrity Report"
    acronyms = {
        "arp": "ARP",
        "cpu": "CPU",
        "csv": "CSV",
        "dns": "DNS",
        "evtx": "EVTX",
        "ip": "IP",
        "json": "JSON",
        "mac": "MAC",
        "ntuser": "NTUSER",
        "ram": "RAM",
        "rdp": "RDP",
        "raw": "RAW",
        "sha256": "SHA-256",
        "usb": "USB",
        "usrclass": "UsrClass",
        "wifi": "WiFi",
    }
    normalized = re.sub(r"(?i)sha[- ]?256", "sha256", normalized)
    words = re.sub(r"[-\s]+", " ", normalized).split()
    return " ".join(
        acronyms.get(word.casefold(), word[:1].upper() + word[1:].lower())
        for word in words
    )


def legacy_output_filename(
    artifact_id: str,
    artifact_name: str,
    output_type: str,
    *,
    unique_suffix: str | None = None,
) -> str:
    """Return the former lowercase-snake filename for legacy-path discovery."""
    parts = [_filename_component(artifact_id, "artifact_id", uppercase=True)]
    for value, label in (
        (artifact_name, "artifact_name"),
        (output_type, "output_type"),
    ):
        component = _filename_component(value, label).casefold()
        parts.append(re.sub(r"[^a-z0-9]+", "_", component).strip("_"))
    if unique_suffix is not None:
        parts.append(
            _filename_component(
                unique_suffix,
                "unique_suffix",
                preserve_hyphens=True,
                preserve_case=True,
            )
        )
    return "_".join(parts) + ".json"


def previous_output_filename(
    artifact_id: str,
    artifact_name: str,
    output_type: str,
    *,
    unique_suffix: str | None = None,
) -> str:
    """Return the intermediate ID-prefixed readable filename for discovery."""
    parts = [
        _filename_component(artifact_id, "artifact_id", uppercase=True),
        _readable_filename_component(artifact_name, "artifact_name"),
        _readable_filename_component(
            _readable_output_type(output_type),
            "output_type",
        ),
    ]
    if unique_suffix is not None:
        parts.append(_readable_filename_component(unique_suffix, "unique_suffix"))
    filename = " - ".join(parts) + ".json"
    if len(filename) > 240:
        raise ValueError("Generated JSON report filename exceeds the safe Windows length.")
    return filename


def build_output_filename(
    artifact_id: str,
    artifact_name: str,
    output_type: str,
    *,
    unique_suffix: str | None = None,
) -> str:
    """Build a traversal-safe report filename with an optional collision discriminator."""
    artifact_component = _filename_component(
        artifact_id,
        "artifact_id",
        uppercase=True,
    )
    name_component = _readable_filename_component(artifact_name, "artifact_name")
    type_component = _readable_filename_component(
        _readable_output_type(output_type),
        "output_type",
    )
    if (
        artifact_component == "A08"
        and name_component.casefold() == "registry hives"
        and type_component.casefold() == "manifest"
    ) or (
        artifact_component == "A09"
        and name_component.casefold() == "windows event logs"
        and type_component.casefold() == "exports"
    ):
        filename = legacy_output_filename(
            artifact_component,
            name_component,
            output_type,
            unique_suffix=unique_suffix,
        )
        if len(filename) > 240:
            raise ValueError(
                "Generated JSON report filename exceeds the safe Windows length."
            )
        return filename
    parts = [name_component, type_component]
    if unique_suffix is not None:
        parts.append(_readable_filename_component(unique_suffix, "unique_suffix"))
    filename = " - ".join(parts) + ".json"
    if len(filename) > 240:
        raise ValueError("Generated JSON report filename exceeds the safe Windows length.")
    return filename


class _IntegritySnapshotPath(str):
    def stat(self):
        return Path(_windows_integrity_path(str(self))).stat()

    def open(self, mode="r", *args, **kwargs):
        return Path(_windows_integrity_path(str(self))).open(mode, *args, **kwargs)

    def relative_to(self, root):
        return Path(str(self)).relative_to(Path(root))


def _windows_integrity_path(path: str | os.PathLike[str]) -> str:
    value = os.fspath(path)
    if os.name != "nt":
        return value
    if value.startswith("\\\\?\\"):
        return value
    absolute = os.path.abspath(value)
    if absolute.startswith("\\\\"):
        return "\\\\?\\UNC\\" + absolute[2:]
    return "\\\\?\\" + absolute


def _integrity_windows_io_path(path: str | os.PathLike[str]) -> str:
    return _windows_integrity_path(path)


def integrity_snapshot(
    root: str | os.PathLike[str],
    excluded_paths: Iterable[str | os.PathLike[str]] = (),
) -> dict[_IntegritySnapshotPath, tuple[int, int, int]]:
    """Enumerate retained outputs with Windows extended-length path support."""
    root_path = Path(root)
    if not root_path.is_dir():
        raise OSError(f"Integrity snapshot root is missing or inaccessible: {root_path}")

    excluded = {
        os.path.normcase(os.path.abspath(os.fspath(path)))
        for path in excluded_paths
    }
    result: dict[_IntegritySnapshotPath, tuple[int, int, int]] = {}
    io_root = Path(_windows_integrity_path(root_path))
    try:
        def _raise_walk_error(error):
            raise error

        for current, folders, filenames in os.walk(
            io_root,
            onerror=_raise_walk_error,
        ):
            for filename in filenames:
                io_path = Path(current) / filename
                logical_path = str(io_path)
                if os.name == "nt":
                    if logical_path.startswith("\\\\?\\UNC\\"):
                        logical_path = "\\\\" + logical_path[len("\\\\?\\UNC\\"):]
                    elif logical_path.startswith("\\\\?\\"):
                        logical_path = logical_path[4:]
                logical_path = os.path.normpath(logical_path)
                if os.path.normcase(os.path.abspath(logical_path)) in excluded:
                    continue
                info = io_path.stat()
                result[_IntegritySnapshotPath(logical_path)] = (
                    info.st_size,
                    info.st_mtime_ns,
                    info.st_ctime_ns,
                )
    except (OSError, ValueError):
        raise
    return result


def build_integrity_document_with_extended_paths(
    report: Mapping[str, Any],
    *,
    artifact_id: str,
    artifact_name: str,
) -> dict[str, Any]:
    """Build integrity output using extended-length paths for every file operation."""
    root = Path(report.get("output_directory", ""))
    io_root = Path(_windows_integrity_path(root))
    outputs: list[dict[str, Any]] = []
    diagnostics: list[str] = []

    for original in report.get("outputs", []):
        if not isinstance(original, Mapping):
            continue
        relative_value = original.get("path")
        if not isinstance(relative_value, str) or not relative_value:
            continue
        relative = Path(relative_value)
        if relative.is_absolute() or ".." in relative.parts:
            outputs.append(
                {
                    "path": relative_value,
                    "size_bytes": None,
                    "sha256": None,
                    "verification_sha256": None,
                    "verification_status": "failed",
                    "error": "Integrity output path escaped the collector evidence root.",
                }
            )
            diagnostics.append(
                f"Rejected unsafe integrity output path: {relative_value}"
            )
            continue

        physical = root / relative
        entry: dict[str, Any] = {
            "path": relative.as_posix(),
            "size_bytes": original.get("size_bytes"),
            "sha256": None,
            "verification_sha256": None,
            "last_modified_utc": None,
            "hash_timestamp_utc": None,
            "verification_timestamp_utc": None,
            "verification_status": "failed",
            "error": None,
        }
        try:
            physical = Path(_windows_integrity_path(physical))
            before = physical.stat()
            metadata = (
                before.st_size,
                before.st_mtime_ns,
                before.st_ctime_ns,
                before.st_dev,
                before.st_ino,
            )
            entry["size_bytes"] = before.st_size
            entry["last_modified_utc"] = datetime.fromtimestamp(
                before.st_mtime,
                timezone.utc,
            ).isoformat()

            def sha256_pass() -> str:
                digest = hashlib.sha256()
                with physical.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                        digest.update(chunk)
                return digest.hexdigest()

            entry["sha256"] = sha256_pass()
            entry["hash_timestamp_utc"] = datetime.now(
                timezone.utc
            ).isoformat(timespec="microseconds")
            after_first = physical.stat()
            if (
                after_first.st_size,
                after_first.st_mtime_ns,
                after_first.st_ctime_ns,
                after_first.st_dev,
                after_first.st_ino,
            ) != metadata:
                raise RuntimeError(
                    "Saved file metadata changed during first read."
                )
            entry["verification_sha256"] = sha256_pass()
            entry["verification_timestamp_utc"] = datetime.now(
                timezone.utc
            ).isoformat(timespec="microseconds")
            after_second = physical.stat()
            if (
                after_second.st_size,
                after_second.st_mtime_ns,
                after_second.st_ctime_ns,
                after_second.st_dev,
                after_second.st_ino,
            ) != metadata:
                raise RuntimeError(
                    "Saved file metadata changed during independent verification read."
                )
            if entry["sha256"] != entry["verification_sha256"]:
                raise RuntimeError(
                    "Saved-file SHA-256 mismatch between independent reads."
                )
            entry["verification_status"] = "verified"
        except (OSError, ValueError, RuntimeError) as exc:
            entry["error"] = str(exc)
            diagnostics.append(str(exc))
        outputs.append(entry)

    canonical = {
        "schema_version": 1,
        "artifact_id": artifact_id,
        "artifact_name": artifact_name,
        "collector": report.get("collector", "collector.py"),
        "hash_algorithm": "SHA-256",
        "verification_status": (
            "failed"
            if any(item["verification_status"] == "failed" for item in outputs)
            else "verified"
            if outputs
            else "not_run"
        ),
        "verification_method": (
            "Two independent reads of saved output files; SHA-256 comparison "
            "and size, mtime, ctime, device and file identity stability checks."
        ),
        "collection_started_at_utc": report.get("collection_started_at_utc"),
        "collection_ended_at_utc": report.get("collection_ended_at_utc"),
        "collection_status": report.get("collection_status"),
        "collection_exit_code": report.get("collection_exit_code"),
        "output_directory": str(root),
        "outputs": sorted(outputs, key=lambda item: item["path"].casefold()),
        "manifest": report.get("consolidated_reports", report.get("manifest", {})),
        "error": report.get("error"),
        "errors": [*report.get("errors", []), *diagnostics],
        "generated_at_utc": datetime.now(
            timezone.utc
        ).isoformat(timespec="microseconds"),
        "generated_at_local": datetime.now().astimezone().isoformat(
            timespec="microseconds"
        ),
    }
    if canonical["manifest"] == {}:
        canonical.pop("manifest")
    return build_legacy_integrity_document(
        canonical,
        artifact_id=artifact_id,
        artifact_name=artifact_name,
    )


def integrity_report_paths(
    output_directory: str | os.PathLike[str],
    artifact_id: str,
    artifact_name: str,
) -> frozenset[Path]:
    directory = Path(output_directory)
    return frozenset(
        {
            directory / f"{artifact_name}_Hash & Timestamp Report.json",
            directory / legacy_output_filename(artifact_id, artifact_name, "integrity"),
            directory / previous_output_filename(artifact_id, artifact_name, "integrity"),
            directory / build_output_filename(
                artifact_id,
                artifact_name,
                "integrity",
            ),
        }
    )


def prepare_integrity_report_destination(
    output_directory: str | os.PathLike[str],
    artifact_id: str,
    artifact_name: str,
    *,
    path_exists: Callable[[Path], bool] | None = None,
) -> tuple[Path, frozenset[Path]]:
    """Reject either existing report name and return the canonical path and exclusions."""
    directory = Path(output_directory)
    report_paths = integrity_report_paths(directory, artifact_id, artifact_name)
    canonical_path = directory / build_output_filename(
        artifact_id,
        artifact_name,
        "integrity",
    )
    exists = path_exists or Path.exists
    for candidate in report_paths:
        if exists(candidate):
            raise FileExistsError(
                f"Existing report preserved; choose a fresh output directory: {candidate}"
            )
    return canonical_path, report_paths


def publish_file_no_replace(
    source: str | os.PathLike[str],
    destination: str | os.PathLike[str],
) -> None:
    """Publish a completed report atomically without replacing a destination."""
    source_path = os.fspath(source)
    destination_path = os.fspath(destination)
    if os.name == "nt":
        os.rename(source_path, destination_path)
        return
    os.link(source_path, destination_path)
    os.unlink(source_path)


_LEGACY_DYNAMIC_FILENAME_PREFIXES = {
    ("A01", "collection"): "RAM_collection_",
    ("A06", "inventory"): "Services-",
    ("A07", "inventory"): "Scheduled Tasks Enumeration_",
    ("A25", "volume"): "BitLocker-",
    ("A29", "inventory"): "WiFiProfiles_",
    ("A39", "inventory"): "UserProfileInformation_",
    ("A42", "inventory"): "Logon Sessions-",
    ("A84", "jobs"): "bits_transfer_jobs_",
    ("A87", "configuration"): "audit_event_log_configuration_",
}


def standardize_output_path(
    path: str | os.PathLike[str],
    document: Mapping[str, Any],
) -> Path:
    """Return the approved generated filename while retaining known unique suffixes."""
    target = Path(path)
    if not isinstance(document, Mapping):
        raise TypeError("document must be a mapping to standardize its output filename.")
    if document.get("schema_version") not in (None, SCHEMA_VERSION) or document.get(
        "document_type"
    ) not in {"artifact_data", "integrity_report"}:
        raise ValueError("Only Custos JSON V2 reports have standardized output filenames.")
    metadata = document.get("metadata")
    if not isinstance(metadata, Mapping):
        raise ValueError("Custos JSON V2 report metadata is missing.")
    artifact_id = metadata.get("artifact_id")
    artifact_name = metadata.get("artifact_name")
    output_type = (
        "integrity"
        if document.get("document_type") == "integrity_report"
        else metadata.get("output_type")
    )
    if not all(isinstance(value, str) and value.strip() for value in (
        artifact_id,
        artifact_name,
        output_type,
    )):
        raise ValueError("Custos JSON V2 filename metadata is incomplete.")

    standard_base = build_output_filename(
        artifact_id,
        artifact_name,
        output_type,
    )[:-5]
    unique_suffix = None
    canonical_prefix = standard_base + " - "
    if target.stem.casefold().startswith(canonical_prefix.casefold()):
        unique_suffix = target.stem[len(canonical_prefix):]
    else:
        previous_base = previous_output_filename(
            artifact_id,
            artifact_name,
            output_type,
        )[:-5]
        previous_prefix = previous_base + " - "
        if target.stem.casefold().startswith(previous_prefix.casefold()):
            unique_suffix = target.stem[len(previous_prefix):]
        else:
            legacy_base = legacy_output_filename(
                artifact_id,
                artifact_name,
                output_type,
            )[:-5]
            legacy_prefix = legacy_base + "_"
            if target.stem.casefold().startswith(legacy_prefix.casefold()):
                unique_suffix = target.stem[len(legacy_prefix):]
            else:
                prefix = _LEGACY_DYNAMIC_FILENAME_PREFIXES.get(
                    (artifact_id.upper(), output_type.casefold())
                )
                if prefix is not None and target.stem.casefold().startswith(prefix.casefold()):
                    unique_suffix = target.stem[len(prefix):]
    standardized = target.with_name(
        build_output_filename(
            artifact_id,
            artifact_name,
            output_type,
            unique_suffix=unique_suffix or None,
        )
    )
    if standardized != target and standardized.exists():
        raise FileExistsError(
            f"Existing generated report preserved; refusing to replace {standardized}."
        )
    return standardized


def _rewrite_output_filename_references(
    value: Any,
    reference_paths: Iterable[tuple[str | int, ...]],
    old_path: str,
    new_path: str,
) -> Any:
    def replace_at_path(current: Any, parts: tuple[str | int, ...]) -> Any:
        if not parts:
            if current != old_path:
                raise ValueError(
                    "Explicit generated-output reference does not match the "
                    "original report destination."
                )
            return new_path

        head, *tail = parts
        remaining = tuple(tail)
        if isinstance(current, Mapping):
            if head not in current:
                raise KeyError(f"Generated-output reference path is missing: {parts!r}")
            updated = dict(current)
            updated[head] = replace_at_path(current[head], remaining)
            return updated
        if isinstance(current, list) and isinstance(head, int) and not isinstance(head, bool):
            if head < 0 or head >= len(current):
                raise IndexError(f"Generated-output reference index is invalid: {parts!r}")
            updated = list(current)
            updated[head] = replace_at_path(current[head], remaining)
            return updated
        if isinstance(current, tuple) and isinstance(head, int) and not isinstance(head, bool):
            if head < 0 or head >= len(current):
                raise IndexError(f"Generated-output reference index is invalid: {parts!r}")
            updated = list(current)
            updated[head] = replace_at_path(current[head], remaining)
            return tuple(updated)
        raise TypeError(f"Generated-output reference path is invalid: {parts!r}")

    updated_document = value
    for reference_path in reference_paths:
        if not isinstance(reference_path, tuple) or not reference_path:
            raise ValueError("Generated-output reference paths must be non-empty tuples.")
        updated_document = replace_at_path(updated_document, reference_path)
    return updated_document
