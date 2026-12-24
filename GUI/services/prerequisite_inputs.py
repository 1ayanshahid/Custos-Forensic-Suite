from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from GUI.services.json_v2 import (
    build_output_filename,
    legacy_output_filename,
    previous_output_filename,
)


class PrerequisiteInputError(RuntimeError):
    pass


@dataclass(frozen=True)
class A08Inputs:
    output_directory: Path
    context_path: Path
    hives: dict[str, Path]
    profiles: tuple[dict[str, str], ...]
    warnings: tuple[str, ...]
    timestamp: str


def _timestamp(value: Any, label: str) -> str:
    if not isinstance(value, str):
        raise PrerequisiteInputError(f"{label} has no valid acquisition timestamp.")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise PrerequisiteInputError(
            f"{label} has no valid acquisition timestamp."
        ) from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise PrerequisiteInputError(f"{label} timestamp is not recorded in UTC.")
    return value


def _read_json(path: Path, label: str) -> dict[str, Any]:
    if path.is_symlink() or not path.is_file():
        raise PrerequisiteInputError(f"{label} is missing or unsafe: {path}")
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise PrerequisiteInputError(f"Could not read {label} at {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise PrerequisiteInputError(f"{label} is malformed: {path}")
    return value


def _resolved_root(path: Path, label: str) -> Path:
    if path.is_symlink():
        raise PrerequisiteInputError(f"{label} cannot be a symbolic link: {path}")
    try:
        root = path.expanduser().resolve(strict=True)
    except OSError as exc:
        raise PrerequisiteInputError(f"{label} is unavailable: {path}: {exc}") from exc
    if not root.is_dir():
        raise PrerequisiteInputError(f"{label} is not a directory: {root}")
    return root


def _check_context(
    context: dict[str, Any],
    *,
    expected_run_id: str | None,
    expected_case_id: str | None,
    expected_computer: str | None,
    label: str,
) -> None:
    if context.get("schema_version") != 1:
        raise PrerequisiteInputError(f"{label} has an unsupported provenance format.")
    if not isinstance(context.get("source_computer"), str) or not context["source_computer"].strip():
        raise PrerequisiteInputError(f"{label} does not identify its source computer.")
    _timestamp(context.get("captured_at_utc"), label)
    if expected_run_id and context.get("run_id") != expected_run_id:
        raise PrerequisiteInputError(f"{label} belongs to a different acquisition run.")
    if expected_case_id and context.get("case_id") != expected_case_id:
        raise PrerequisiteInputError(f"{label} belongs to a different case.")
    if (
        expected_computer
        and context["source_computer"].casefold() != expected_computer.casefold()
    ):
        raise PrerequisiteInputError(
            f"{label} identifies a different source computer "
            f"({context['source_computer']})."
        )


def _expected_file(
    root: Path,
    record: dict[str, Any],
    name: str,
    *,
    subdirectory: str,
    signature: bytes,
    parser_factory: Callable[[str], Any] | None = None,
    label: str,
) -> Path:
    if record.get("status") != "collected":
        detail = record.get("stderr") or record.get("error") or record.get("status")
        raise PrerequisiteInputError(f"{label} did not collect {name}: {detail}")
    saved_as = record.get("saved_as")
    if not isinstance(saved_as, str) or Path(saved_as).name.casefold() != name.casefold():
        raise PrerequisiteInputError(f"{label} metadata does not identify {name}.")

    candidates = (root / subdirectory / name, root / name)
    expected = next((candidate for candidate in candidates if candidate.is_file()), candidates[0])
    if any(
        parent.is_symlink()
        for parent in expected.parents
        if parent == root or root in parent.parents
    ) or expected.is_symlink():
        raise PrerequisiteInputError(f"{label} export cannot be a symbolic link: {expected}")
    try:
        expected = expected.resolve(strict=True)
        recorded = Path(saved_as)
        if not recorded.is_absolute():
            recorded = root / recorded
        recorded = recorded.resolve(strict=True)
    except OSError as exc:
        raise PrerequisiteInputError(
            f"Required {label} export is missing or unreadable: {exc}"
        ) from exc
    if not expected.is_relative_to(root):
        raise PrerequisiteInputError(
            f"{label} export resolves outside its selected export directory: {expected}"
        )
    if recorded != expected:
        raise PrerequisiteInputError(
            f"{label} metadata points {name} outside its selected export directory."
        )

    digest = hashlib.sha256()
    try:
        with expected.open("rb") as stream:
            header = stream.read(8)
            digest.update(header)
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(block)
            size = os.fstat(stream.fileno()).st_size
        with expected.open("rb"):
            pass
    except OSError as exc:
        raise PrerequisiteInputError(
            f"Required {label} export is unreadable: {expected}: {exc}"
        ) from exc
    if not header.startswith(signature):
        raise PrerequisiteInputError(f"{label} export has an invalid file signature: {expected}")
    if record.get("size") != size:
        raise PrerequisiteInputError(f"{label} export size does not match its manifest: {expected}")
    recorded_hash = record.get("sha256")
    if (
        not isinstance(recorded_hash, str)
        or digest.hexdigest().casefold() != recorded_hash.casefold()
    ):
        raise PrerequisiteInputError(
            f"{label} export SHA-256 does not match its manifest: {expected}"
        )
    collected_at = record.get("collected_at")
    if collected_at is not None:
        _timestamp(collected_at, f"{label} export {name}")
    if parser_factory is not None:
        try:
            parser_factory(str(expected))
        except Exception as exc:
            raise PrerequisiteInputError(
                f"{label} export cannot be opened by its parser: {expected}: {exc}"
            ) from exc
    return expected


def _manifest_fields(manifest: dict[str, Any], label: str) -> dict[str, Any]:
    schema_version = manifest.get("schema_version")
    document_type = manifest.get("document_type")
    if schema_version not in (None, "2.0"):
        return manifest
    if document_type != "artifact_data":
        if schema_version is None and document_type is None:
            return manifest
        raise PrerequisiteInputError(f"{label} has an unsupported V2 document type.")
    data = manifest.get("data")
    collection = manifest.get("collection")
    if not isinstance(data, dict) or not isinstance(collection, dict):
        raise PrerequisiteInputError(f"{label} has malformed V2 data or collection sections.")
    result = dict(data)
    status = collection.get("status")
    if status is None:
        status = collection.get("original_status")
    if status == "success":
        status = "collected"
    result["status"] = status
    return result


def _resolve_report_path(
    root: Path,
    current_name: str,
    legacy_names: tuple[str, ...],
    label: str,
) -> Path:
    expected_names = {current_name.casefold(), *(name.casefold() for name in legacy_names)}
    try:
        candidates = [
            path
            for path in root.iterdir()
            if path.name.casefold() in expected_names
        ]
    except OSError as exc:
        raise PrerequisiteInputError(
            f"Cannot inspect {label} directory {root}: {exc}"
        ) from exc
    if len(candidates) > 1:
        raise PrerequisiteInputError(
            f"{label} has ambiguous current and legacy report files: "
            + ", ".join(sorted(path.name for path in candidates))
        )
    if candidates and (
        candidates[0].is_symlink() or not candidates[0].is_file()
    ):
        raise PrerequisiteInputError(
            f"{label} report is missing or unsafe: {candidates[0]}"
        )
    return candidates[0] if candidates else root / current_name


def _load_a08_manifest(root: Path) -> tuple[dict[str, Any], list[dict[str, Any]], str]:
    manifest_path = _resolve_report_path(
        root,
        build_output_filename("A08", "Registry Hives", "manifest"),
        (
            legacy_output_filename("A08", "Registry Hives", "manifest"),
            previous_output_filename("A08", "Registry Hives", "manifest"),
            "Registry Hives - Manifest.json",
            "Registry Hive_Output.json",
        ),
        "A08 acquisition manifest",
    )
    manifest = _manifest_fields(
        _read_json(manifest_path, "A08 acquisition manifest"),
        "A08 acquisition manifest",
    )
    if manifest.get("status") != "collected":
        raise PrerequisiteInputError(
            f"A08 manifest does not report a completed collection: {manifest_path}"
        )
    timestamp = _timestamp(manifest.get("utc"), "A08 manifest")
    records = manifest.get("records")
    if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
        raise PrerequisiteInputError(f"A08 manifest has an invalid records list: {manifest_path}")
    return manifest, records, timestamp


def validate_a08_exports(
    output_directory: Path,
    context_path: Path,
    *,
    required_hives: tuple[str, ...] = (),
    include_ntuser: bool = False,
    include_usrclass: bool = False,
    parser_factory: Callable[[str], Any] | None = None,
    expected_run_id: str | None = None,
    expected_case_id: str | None = None,
    expected_computer: str | None = None,
) -> A08Inputs:
    root = _resolved_root(output_directory, "A08 export directory")
    manifest, records, timestamp = _load_a08_manifest(root)
    context = _read_json(context_path, "A08 source/profile context")
    _check_context(
        context,
        expected_run_id=expected_run_id,
        expected_case_id=expected_case_id,
        expected_computer=expected_computer,
        label="A08 source/profile context",
    )
    profile_rows = context.get("profiles")
    if not isinstance(profile_rows, list) or not all(
        isinstance(item, dict) for item in profile_rows
    ):
        raise PrerequisiteInputError("A08 source/profile context has an invalid profile list.")
    profiles: list[dict[str, str]] = []
    profiles_by_name: dict[str, list[dict[str, str]]] = {}
    for profile in profile_rows:
        name, sid, local_path = (
            profile.get("profile_name"),
            profile.get("sid"),
            profile.get("profile_path"),
        )
        if not all(isinstance(value, str) and value.strip() for value in (name, sid, local_path)):
            raise PrerequisiteInputError("A08 source/profile context contains an incomplete profile.")
        normalized = {
            "profile_name": name,
            "sid": sid,
            "profile_path": local_path,
        }
        profiles.append(normalized)
        profiles_by_name.setdefault(name.casefold(), []).append(normalized)

    records_by_hive: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        name = record.get("hive")
        if isinstance(name, str):
            records_by_hive.setdefault(name.casefold(), []).append(record)

    hives: dict[str, Path] = {}
    for name in required_hives:
        matches = records_by_hive.get(name.casefold(), [])
        if len(matches) != 1:
            raise PrerequisiteInputError(
                f"A08 manifest must contain exactly one {name} export; found {len(matches)}."
            )
        hives[name] = _expected_file(
            root,
            matches[0],
            name,
            subdirectory="Registry Hives_Files",
            signature=b"regf",
            parser_factory=parser_factory,
            label="A08",
        )

    selected_user_records: list[dict[str, Any]] = []
    if include_ntuser:
        selected_user_records.extend(
            record for record in records
            if isinstance(record.get("hive"), str)
            and record["hive"].startswith("NTUSER_")
        )
    if include_usrclass:
        selected_user_records.extend(
            record for record in records
            if isinstance(record.get("hive"), str)
            and record["hive"].startswith("UsrClass_")
        )

    warnings: list[str] = []
    seen: set[str] = set()
    valid_profiles: list[dict[str, str]] = []
    for record in selected_user_records:
        hive_name = record["hive"]
        folded = hive_name.casefold()
        if folded in seen:
            raise PrerequisiteInputError(f"A08 manifest contains duplicate user-hive records for {hive_name}.")
        seen.add(folded)
        prefix, profile_name = hive_name.split("_", 1)
        matches = profiles_by_name.get(profile_name.casefold(), [])
        if len(matches) != 1:
            warnings.append(
                f"{hive_name} does not map to exactly one profile recorded during A08 collection."
            )
            continue
        try:
            path = _expected_file(
                root,
                record,
                hive_name,
                subdirectory="Registry Hives_Files",
                signature=b"regf",
                parser_factory=parser_factory,
                label="A08",
            )
        except PrerequisiteInputError as exc:
            warnings.append(str(exc))
            continue
        hives[hive_name] = path
        valid_profiles.append({**matches[0], "hive_name": hive_name, "prefix": prefix})

    if include_ntuser and not any(name.startswith("NTUSER_") for name in hives):
        raise PrerequisiteInputError("A08 has no verified NTUSER export mapped to a collected profile.")
    if (
        include_usrclass
        and not any(name.startswith("UsrClass_") for name in hives)
        and not (include_ntuser and any(name.startswith("NTUSER_") for name in hives))
    ):
        raise PrerequisiteInputError("A08 has no verified current-profile UsrClass export.")
    if include_usrclass and not any(name.startswith("UsrClass_") for name in hives):
        warnings.append("No verified UsrClass export is available; NTUSER exports remain usable.")

    return A08Inputs(
        root,
        context_path.resolve(strict=True),
        hives,
        tuple(valid_profiles),
        tuple(dict.fromkeys(warnings)),
        timestamp,
    )


def validate_a09_exports(
    output_directory: Path,
    context_path: Path,
    filenames: tuple[str, ...],
    *,
    expected_run_id: str | None = None,
    expected_case_id: str | None = None,
    expected_computer: str | None = None,
    check_readability: bool = True,
) -> dict[str, Path]:
    root = _resolved_root(output_directory, "A09 export directory")
    manifest_path = _resolve_report_path(
        root,
        build_output_filename("A09", "Windows Event Logs", "exports"),
        (
            legacy_output_filename("A09", "Windows Event Logs", "exports"),
            previous_output_filename("A09", "Windows Event Logs", "exports"),
            "Windows Event Logs - Exports.json",
            "Windows Event Logs_Output.json",
        ),
        "A09 acquisition manifest",
    )
    manifest = _manifest_fields(
        _read_json(manifest_path, "A09 acquisition manifest"),
        "A09 acquisition manifest",
    )
    if manifest.get("status") not in {"collected", "partial"}:
        raise PrerequisiteInputError(f"A09 manifest has no completed export: {manifest_path}")
    _timestamp(manifest.get("utc"), "A09 manifest")
    context = _read_json(context_path, "A09 source context")
    _check_context(
        context,
        expected_run_id=expected_run_id,
        expected_case_id=expected_case_id,
        expected_computer=expected_computer,
        label="A09 source context",
    )
    records = manifest.get("evtx_exports", manifest.get("records"))
    if not isinstance(records, list) or not all(isinstance(item, dict) for item in records):
        raise PrerequisiteInputError(f"A09 manifest has an invalid export list: {manifest_path}")
    by_channel: dict[str, list[dict[str, Any]]] = {}
    for record in records:
        channel = record.get("channel")
        if isinstance(channel, str):
            by_channel.setdefault(channel.casefold(), []).append(record)

    result: dict[str, Path] = {}
    for filename in filenames:
        channel = Path(filename).stem.replace("_", "/")
        matches = by_channel.get(channel.casefold(), [])
        if len(matches) != 1:
            raise PrerequisiteInputError(
                f"A09 manifest must contain exactly one {channel} export; found {len(matches)}."
            )
        path = _expected_file(
            root,
            matches[0],
            filename,
            subdirectory="Windows Event Logs_Files",
            signature=b"ElfFile",
            label="A09",
        )
        if check_readability:
            tool = shutil.which("wevtutil.exe") or shutil.which("wevtutil")
            if not tool:
                raise PrerequisiteInputError("Windows wevtutil is unavailable to validate A09 exports.")
            try:
                probe = subprocess.run(
                    [tool, "qe", str(path), "/lf:true", "/c:1", "/f:xml"],
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
            except OSError as exc:
                raise PrerequisiteInputError(f"Could not start wevtutil for {path}: {exc}") from exc
            if probe.returncode != 0:
                raise PrerequisiteInputError(
                    f"A09 export is not readable as EVTX: {path}: "
                    f"{probe.stderr.strip() or 'wevtutil could not query it'}"
                )
        result[filename] = path
    return result


def _option_value(option: str, arguments: list[str]) -> str | None:
    values: list[str] = []
    for index, value in enumerate(arguments):
        if value == option:
            if index + 1 >= len(arguments) or arguments[index + 1].startswith("--"):
                raise PrerequisiteInputError(f"{option} requires a path value.")
            values.append(arguments[index + 1])
        elif value.startswith(option + "="):
            values.append(value.split("=", 1)[1])
    if len(values) > 1:
        raise PrerequisiteInputError(f"{option} was supplied more than once.")
    return values[0] if values else None


def _option_values(option: str, arguments: list[str]) -> list[str]:
    values: list[str] = []
    for index, value in enumerate(arguments):
        if value == option:
            if index + 1 >= len(arguments) or arguments[index + 1].startswith("--"):
                raise PrerequisiteInputError(f"{option} requires a value.")
            values.append(arguments[index + 1])
        elif value.startswith(option + "="):
            values.append(value.split("=", 1)[1])
    return values


def _explicit_paths(
    option: str,
    arguments: list[str],
    expected: dict[str, Path],
    label: str,
) -> None:
    supplied: dict[str, Path] = {}
    for item in _option_values(option, arguments):
        name, separator, raw_path = item.partition("=")
        if not separator or not name or not raw_path or name in supplied:
            raise PrerequisiteInputError(f"{option} contains an invalid or duplicate export path.")
        try:
            supplied[name] = Path(raw_path).resolve(strict=True)
        except OSError as exc:
            raise PrerequisiteInputError(
                f"Explicit {label} export path is unavailable: {raw_path}: {exc}"
            ) from exc
    expected_resolved = {name: path.resolve(strict=True) for name, path in expected.items()}
    if supplied != expected_resolved:
        raise PrerequisiteInputError(
            f"Explicit {label} export paths do not match the validated prerequisite manifest."
        )


def explicit_a08_inputs_from_argv(
    project_root: Path,
    *,
    required_hives: tuple[str, ...] = (),
    include_ntuser: bool = False,
    include_usrclass: bool = False,
    parser_factory: Callable[[str], Any] | None = None,
    error_type: type[Exception] = PrerequisiteInputError,
) -> A08Inputs | None:
    try:
        arguments = sys.argv[1:]
        directory = _option_value("--custos-a08-input-dir", arguments)
        context = _option_value("--custos-a08-context", arguments)
        if directory is None and context is None:
            return None
        if not directory or not context:
            raise PrerequisiteInputError(
                "Explicit A08 routing requires both --custos-a08-input-dir and --custos-a08-context."
            )
        validated = validate_a08_exports(
            Path(directory),
            Path(context),
            required_hives=required_hives,
            include_ntuser=include_ntuser,
            include_usrclass=include_usrclass,
            parser_factory=parser_factory,
            expected_run_id=os.environ.get("CUSTOS_RUN_ID"),
            expected_case_id=os.environ.get("CUSTOS_CASE_ID"),
            expected_computer=os.environ.get("CUSTOS_SOURCE_COMPUTER"),
        )
        _explicit_paths(
            "--custos-a08-hive",
            arguments,
            validated.hives,
            "A08 hive",
        )
        return validated
    except PrerequisiteInputError as exc:
        if error_type is PrerequisiteInputError:
            raise
        raise error_type(str(exc)) from exc


def explicit_a09_inputs_from_argv(
    project_root: Path,
    filenames: tuple[str, ...],
    *,
    error_type: type[Exception] = PrerequisiteInputError,
) -> dict[str, Path] | None:
    try:
        arguments = sys.argv[1:]
        directory = _option_value("--custos-a09-input-dir", arguments)
        context = _option_value("--custos-a09-context", arguments)
        if directory is None and context is None:
            return None
        if not directory or not context:
            raise PrerequisiteInputError(
                "Explicit A09 routing requires both --custos-a09-input-dir and --custos-a09-context."
            )
        validated = validate_a09_exports(
            Path(directory),
            Path(context),
            filenames,
            expected_run_id=os.environ.get("CUSTOS_RUN_ID"),
            expected_case_id=os.environ.get("CUSTOS_CASE_ID"),
            expected_computer=os.environ.get("CUSTOS_SOURCE_COMPUTER"),
        )
        _explicit_paths(
            "--custos-a09-evtx",
            arguments,
            validated,
            "A09 event-log",
        )
        return validated
    except PrerequisiteInputError as exc:
        if error_type is PrerequisiteInputError:
            raise
        raise error_type(str(exc)) from exc


def write_prerequisite_context(
    path: Path,
    *,
    run_id: str,
    case_id: str,
    profiles: list[tuple[str, str, str]] | None = None,
) -> Path:
    profile_rows = [
        {"profile_name": name, "profile_path": profile_path, "sid": sid}
        for name, profile_path, sid in (profiles or [])
    ]
    source_profile = os.environ.get(
        "CUSTOS_SOURCE_PROFILE",
        os.environ.get("CUSTOS_USERPROFILE", os.environ.get("USERPROFILE", "")),
    )
    normalized_source = os.path.normcase(os.path.normpath(source_profile)) if source_profile else ""
    source_sid = next(
        (
            item["sid"]
            for item in profile_rows
            if normalized_source
            and os.path.normcase(os.path.normpath(item["profile_path"])) == normalized_source
        ),
        "",
    )
    source_computer = (
        os.environ.get("CUSTOS_SOURCE_COMPUTER")
        or os.environ.get("COMPUTERNAME")
        or platform.node()
    )
    record = {
        "schema_version": 1,
        "run_id": run_id,
        "case_id": case_id,
        "source_computer": source_computer,
        "source_profile": source_profile,
        "source_user_sid": source_sid,
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "profiles": profile_rows,
    }
    if not record["source_computer"]:
        raise PrerequisiteInputError("Could not identify the source computer for prerequisite context.")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_symlink() or path.exists():
        raise PrerequisiteInputError(f"Prerequisite context already exists or is unsafe: {path}")
    try:
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(record, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
    except OSError as exc:
        raise PrerequisiteInputError(
            f"Could not write prerequisite context at {path}: {exc}"
        ) from exc
    return path
