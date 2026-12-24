from __future__ import annotations

import json
import os
import platform
import re
import sqlite3
import uuid
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from GUI.services.acquisition import AcquisitionPlan, ProcessInvocation
from GUI.services.core import (
    Artifact,
    ArtifactRegistry,
    AuditService,
    CaseRecord,
    CaseService,
    Database,
    ServiceError,
    StorageService,
    utc_now,
)
from GUI.services.elevated_collector import (
    UAC_CANCELLED_EXIT_CODE,
    ElevationError,
    cleanup_control_directory,
    create_control_directory,
    encode_request,
    is_windows_administrator,
    request_cancellation,
)
from GUI.services.json_v2 import (
    TOOL_VERSION,
    build_output_filename,
    legacy_output_filename,
)
from GUI.ui.presentation import readable_run_references


@dataclass(frozen=True)
class ArtifactDestination:
    directory: Path
    files: tuple[Path, ...] = ()


@dataclass(frozen=True)
class RunLayout:
    run_id: str
    storage_parent: Path
    case_root: Path
    run_path: Path
    destinations: dict[str, ArtifactDestination]
    requires_storage_confirmation: bool
    prerequisite_destinations: dict[str, ArtifactDestination] = field(default_factory=dict)


@dataclass(frozen=True)
class CollectionResult:
    status: str
    reason: str = ""


def sanitize_windows_component(value: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", value).strip(" .")
    if not cleaned:
        raise ServiceError("The artifact display name cannot be used as a Windows folder name.")
    if cleaned.split(".", 1)[0].upper() in {
        "CON", "PRN", "AUX", "NUL",
        *(f"COM{index}" for index in range(1, 10)),
        *(f"LPT{index}" for index in range(1, 10)),
    }:
        cleaned = f"_{cleaned}"
    return cleaned[:120].rstrip(" .")


def _case_json_path(case_root: Path) -> Path:
    return case_root / "case.json"


def _case_metadata_matches(case_root: Path, case_id: str) -> bool:
    metadata = _case_json_path(case_root)
    if metadata.is_symlink() or not metadata.is_file():
        return False
    try:
        value = json.loads(metadata.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return False
    return isinstance(value, dict) and value.get("case_id") == case_id


def _case_directory_name(case: CaseRecord) -> str:
    reference = sanitize_windows_component(case.reference)
    examiner = sanitize_windows_component(case.examiner)
    try:
        created_at = datetime.fromisoformat(case.created_at)
    except ValueError as exc:
        raise ServiceError(f"Case creation time is invalid: {case.created_at}") from exc
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=timezone.utc)
    timestamp = created_at.astimezone().strftime("%Y-%m-%d %H-%M-%S")
    return f"{reference} - {examiner} - {timestamp}"


def _write_case_metadata(case: CaseRecord, storage_parent: Path, path: Path) -> None:
    record = {
        "schema_version": 1,
        "case_id": case.case_id,
        "name": case.name,
        "reference": case.reference,
        "examiner": case.examiner,
        "description": case.description,
        "status": case.status,
        "created_at": case.created_at,
        "storage_parent": str(storage_parent),
    }
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(record, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def finalize_new_case_layout(
    case: CaseRecord,
    storage_parent: Path,
    database: Database,
    audit: AuditService,
    case_service: CaseService,
) -> CaseRecord:
    parent = StorageService.validate_parent(storage_parent)
    if case.storage_path.is_symlink():
        raise ServiceError("The newly created case directory cannot be a symbolic link.")
    source = case.storage_path.resolve(strict=True)
    if source.parent != parent or source.name != case.case_id:
        raise ServiceError("The newly created case directory is not under the selected storage parent.")

    collected_root = parent / "Collected Artifacts"
    if collected_root.is_symlink():
        raise ServiceError("Collected Artifacts cannot be a symbolic link.")
    collected_root.mkdir(exist_ok=True)
    case_root = collected_root / _case_directory_name(case)
    if case_root.exists() or case_root.is_symlink():
        raise ServiceError(f"The new case destination already exists: {case_root}")

    legacy_runs = source / "runs"
    if legacy_runs.is_symlink() or not legacy_runs.is_dir() or any(legacy_runs.iterdir()):
        raise ServiceError("The newly created case contains unexpected data; its storage was not changed.")

    moved = False
    renamed_runs = False
    created_logs = False
    created_metadata = False
    metadata_path = case_root / "case.json"
    try:
        source.rename(case_root)
        moved = True
        (case_root / "runs").rename(case_root / "acquisitions")
        renamed_runs = True
        (case_root / "logs").mkdir()
        created_logs = True
        _write_case_metadata(case, parent, metadata_path)
        created_metadata = True
        with database.transaction() as connection:
            connection.execute(
                "UPDATE cases SET storage_path=? WHERE case_id=?",
                (str(case_root), case.case_id),
            )
            audit.record(
                "case.storage_layout_created",
                case_id=case.case_id,
                details={"storage_parent": str(parent), "storage_path": str(case_root)},
                connection=connection,
            )
    except (OSError, ValueError, ServiceError, sqlite3.Error):
        if created_metadata and metadata_path.is_file():
            metadata_path.unlink()
        logs_path = case_root / "logs"
        if created_logs and logs_path.is_dir() and not any(logs_path.iterdir()):
            logs_path.rmdir()
        acquisitions = case_root / "acquisitions"
        if renamed_runs and acquisitions.is_dir():
            acquisitions.rename(case_root / "runs")
        if moved and case_root.is_dir():
            case_root.rename(source)
        raise
    return case_service.get(case.case_id)


def _layout_case_root(storage_parent: Path, case: CaseRecord) -> tuple[Path, bool]:
    parent = storage_parent.expanduser().resolve()
    collected_root = parent / "Collected Artifacts"
    stored_path = case.storage_path.expanduser().resolve()
    if (
        stored_path.parent == collected_root.resolve()
        and _case_metadata_matches(stored_path, case.case_id)
    ):
        return stored_path, False
    return collected_root / f"CASE-{case.case_id}", True


def _inventory_output_file(artifact: Artifact, purpose: str) -> Path:
    output_type = {
        "Inventory": "inventory",
        "Threads Inventory": "threads",
    }.get(purpose)
    if output_type is None:
        raise ServiceError(f"Unsupported JSON output type: {purpose!r}")
    return Path(
        build_output_filename(
            artifact.artifact_id,
            artifact.name,
            output_type,
        )
    )


def artifact_result_folder_name(artifact: Artifact) -> str:
    return sanitize_windows_component(f"{artifact.artifact_id} - {artifact.name}")


def _artifact_destination(artifact: Artifact, run_path: Path) -> ArtifactDestination:
    name = artifact_result_folder_name(artifact)
    directory = run_path / name
    output = artifact.output
    interface = output.get("interface")
    if interface == "flags":
        files = (
            directory / _inventory_output_file(artifact, "Inventory"),
            directory / _inventory_output_file(artifact, "Threads Inventory"),
        )
        return ArtifactDestination(directory, files)
    if interface == "flag" and output.get("kind") == "file":
        return ArtifactDestination(directory, (directory / _inventory_output_file(artifact, "Inventory"),))
    if interface in {"flag", "environment"}:
        return ArtifactDestination(directory)
    raise ServiceError(f"Unsupported output interface for {artifact.artifact_id}: {interface!r}")


def build_run_layout(
    storage_parent: Path,
    case: CaseRecord,
    plan: AcquisitionPlan,
    registry: ArtifactRegistry,
    prerequisite_ids: tuple[str, ...] = (),
    *,
    reuse: RunLayout | None = None,
) -> RunLayout:
    try:
        parent = storage_parent.expanduser().resolve(strict=True)
    except OSError as exc:
        raise ServiceError(f"Selected storage parent is unavailable: {storage_parent}: {exc}") from exc
    if not parent.is_dir():
        raise ServiceError(f"Selected storage parent is not a directory: {parent}")

    case_root, requires_confirmation = _layout_case_root(parent, case)
    if case_root.is_symlink() or case_root.parent.is_symlink():
        raise ServiceError("The case destination cannot contain a symbolic link.")

    names: dict[str, str] = {}
    destinations: dict[str, ArtifactDestination] = {}
    for artifact_id in plan.scheduled_ids:
        artifact = registry.by_id[artifact_id]
        component = artifact_result_folder_name(artifact)
        folded = component.casefold()
        if folded in names:
            raise ServiceError(
                f"Artifact folder name collision between {names[folded]} and {artifact_id}."
            )
        names[folded] = artifact_id

    if reuse is not None:
        if (
            reuse.storage_parent != parent
            or reuse.case_root != case_root
            or reuse.run_path.is_symlink()
        ):
            raise ServiceError("The reserved prerequisite run no longer matches this case or destination.")
        run_id = reuse.run_id
        run_path = reuse.run_path
    else:
        run_path = None
        for _ in range(10):
            run_id = uuid.uuid4().hex
            reference = readable_run_references(
                [(case.reference, plan.profile, utc_now(), run_id)]
            )[run_id]
            component = (
                f"RUN-{run_id}"
                if reference == run_id
                else sanitize_windows_component(reference)
            )
            candidate = case_root / "acquisitions" / component
            if not candidate.exists() and not candidate.is_symlink():
                run_path = candidate
                break
            for suffix_width in range(6, len(run_id) + 1):
                suffix = run_id[-suffix_width:].upper()
                suffixed_component = sanitize_windows_component(
                    f"{component[: 120 - len(suffix) - 1]}-{suffix}"
                )
                candidate = case_root / "acquisitions" / suffixed_component
                if not candidate.exists() and not candidate.is_symlink():
                    run_path = candidate
                    break
            if run_path is not None:
                break
        else:
            raise ServiceError("Could not reserve a unique acquisition run directory.")
        if run_path is None:
            raise ServiceError("Could not reserve a unique acquisition run directory.")

    prerequisite_destinations: dict[str, ArtifactDestination] = {}
    prerequisite_names: set[str] = set()
    prerequisite_root = run_path / "Prerequisite Artifact Result"
    for artifact_id in dict.fromkeys(prerequisite_ids):
        artifact = registry.by_id.get(artifact_id)
        if artifact is None:
            raise ServiceError(f"Unknown prerequisite artifact: {artifact_id}")
        component = sanitize_windows_component(f"{artifact_id} - {artifact.name}")
        if component.casefold() in prerequisite_names:
            raise ServiceError(f"Prerequisite result folder collision for {artifact_id}.")
        prerequisite_names.add(component.casefold())
        destination = ArtifactDestination(prerequisite_root / component)
        if not destination.directory.resolve().is_relative_to(run_path.resolve()):
            raise ServiceError(
                f"Prerequisite destination escapes the run directory: {destination.directory}"
            )
        prerequisite_destinations[artifact_id] = destination

    for artifact_id in plan.scheduled_ids:
        destination = prerequisite_destinations.get(artifact_id)
        if destination is None:
            destination = _artifact_destination(registry.by_id[artifact_id], run_path)
        if not destination.directory.resolve().is_relative_to(run_path.resolve()):
            raise ServiceError(f"Artifact destination escapes the run directory: {destination.directory}")
        if any(not item.resolve().is_relative_to(destination.directory.resolve()) for item in destination.files):
            raise ServiceError(f"Collector output file escapes its result directory: {artifact_id}")
        destinations[artifact_id] = destination
    for artifact_id in plan.fulfilled_ids:
        destination = prerequisite_destinations.get(artifact_id)
        if destination is None:
            raise ServiceError(
                f"Selected fulfilled artifact {artifact_id} has no prerequisite destination."
            )
        destinations[artifact_id] = destination
    return RunLayout(
        run_id,
        parent,
        case_root,
        run_path,
        destinations,
        requires_confirmation,
        prerequisite_destinations,
    )


class GuiCollectorAdapter:
    def __init__(self, project_root: Path, python_executable: str | None = None) -> None:
        self.project_root = project_root.resolve()
        if python_executable is None:
            if os.name == "nt":
                interpreter = self.project_root / ".venv" / "Scripts" / "python.exe"
            else:
                interpreter = self.project_root / ".venv" / "bin" / "python"
            self.python_executable = str(interpreter)
        else:
            self.python_executable = python_executable

    def preflight(self, artifact: Artifact) -> None:
        interpreter = Path(self.python_executable)
        if not interpreter.is_file():
            raise ServiceError(f"Project Python interpreter is missing: {interpreter}")
        entrypoint = (self.project_root / artifact.directory / artifact.entrypoint).resolve()
        if not entrypoint.is_relative_to(self.project_root):
            raise ServiceError(f"Collector entry point escapes the project root: {entrypoint}")
        if not entrypoint.is_file():
            raise ServiceError(f"Collector entry point is missing: {entrypoint}")
        if artifact.output.get("interface") not in {"environment", "flag", "flags"}:
            raise ServiceError(f"Unsupported output interface for {artifact.artifact_id}.")

    def build_invocation(
        self,
        artifact: Artifact,
        destination: ArtifactDestination,
        *,
        confirm_a09: bool = False,
        prerequisite_inputs: dict[str, Path] | None = None,
        run_id: str | None = None,
        case_id: str | None = None,
        case_reference: str | None = None,
        profile: str | None = None,
        prerequisite_job: bool = False,
    ) -> ProcessInvocation:
        self.preflight(artifact)
        entrypoint = (self.project_root / artifact.directory / artifact.entrypoint).resolve()
        output = artifact.output
        environment = os.environ.copy()
        for key in (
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
            "CUSTOS_COLLECTOR_ENDED_AT_UTC",
        ):
            environment.pop(key, None)
        environment_overrides = {
            "CUSTOS_PROJECT_ROOT": str(self.project_root),
            "CUSTOS_SUITE_ROOT": str(self.project_root),
            "PYTHONUNBUFFERED": "1",
            "CUSTOS_SOURCE_COMPUTER": (
                os.environ.get("COMPUTERNAME")
                or platform.node()
            ),
            "CUSTOS_TOOL_VERSION": TOOL_VERSION,
            "CUSTOS_COLLECTOR_STARTED_AT_UTC": datetime.now(
                timezone.utc
            ).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        }
        for candidate in (destination.directory, *destination.directory.parents):
            if candidate.parent.name.casefold() == "acquisitions":
                environment_overrides[
                    "CUSTOS_ACQUISITION_RUN_REFERENCE"
                ] = candidate.name
                environment_overrides["CUSTOS_CASE_ROOT"] = str(
                    candidate.parent.parent.resolve()
                )
                break
        if run_id:
            environment_overrides["CUSTOS_RUN_ID"] = run_id
        if case_id:
            environment_overrides["CUSTOS_CASE_ID"] = case_id
        if case_reference:
            environment_overrides["CUSTOS_CASE_REFERENCE"] = case_reference
        if profile:
            environment_overrides["CUSTOS_ACQUISITION_PROFILE"] = profile
        environment.update(
            environment_overrides
        )
        arguments = [str(entrypoint)]
        interface = output["interface"]
        if interface == "environment":
            variable = str(output["variable"])
            output_directory = str(destination.directory)
            environment[variable] = output_directory
            environment_overrides[variable] = output_directory
        elif interface == "flag":
            arguments.extend([str(output["flag"]), str(destination.files[0] if destination.files else destination.directory)])
        elif interface == "flags":
            arguments.extend(
                [
                    str(output["primary_flag"]),
                    str(destination.files[0]),
                    str(output["secondary_flag"]),
                    str(destination.files[1]),
                ]
            )
        if artifact.artifact_id == "A08" and prerequisite_job:
            context_file = destination.directory / "custos_prerequisite_context.json"
            environment["CUSTOS_PREREQUISITE_CONTEXT_FILE"] = str(context_file)
            environment_overrides["CUSTOS_PREREQUISITE_CONTEXT_FILE"] = str(context_file)
        if prerequisite_inputs:
            if "A08" in prerequisite_inputs:
                context = prerequisite_inputs.get("A08_CONTEXT")
                if context is None:
                    raise ServiceError("A08 prerequisite routing is missing its source/profile context.")
                arguments.extend(
                    [
                        "--custos-a08-input-dir",
                        str(prerequisite_inputs["A08"]),
                        "--custos-a08-context",
                        str(context),
                    ]
                )
                for key, path in sorted(prerequisite_inputs.items()):
                    if key.startswith("A08_HIVE_"):
                        arguments.extend(
                            [
                                "--custos-a08-hive",
                                f"{key[len('A08_HIVE_'):]}={path}",
                            ]
                        )
            if "A09" in prerequisite_inputs:
                context = prerequisite_inputs.get("A09_CONTEXT")
                if context is None:
                    raise ServiceError("A09 prerequisite routing is missing its source context.")
                arguments.extend(
                    [
                        "--custos-a09-input-dir",
                        str(prerequisite_inputs["A09"]),
                        "--custos-a09-context",
                        str(context),
                    ]
                )
                for key, path in sorted(prerequisite_inputs.items()):
                    if key.startswith("A09_EVTX_"):
                        arguments.extend(
                            [
                                "--custos-a09-evtx",
                                f"{key[len('A09_EVTX_'):]}={path}",
                            ]
                        )
        if artifact.artifact_id == "A28":
            if "A09" in (prerequisite_inputs or {}):
                if not confirm_a09:
                    raise ServiceError(
                        "A28 requires confirmation before using the A09 event-log exports."
                    )
                stdin_payload = None
            elif not confirm_a09:
                raise ServiceError("A28 requires explicit confirmation before its A09 prompt can be answered.")
            else:
                if destination.files:
                    raise ServiceError("A28 does not have a supported output-file contract.")
                stdin_payload = "Y\n"
        else:
            stdin_payload = None

        dotnet_root = self.project_root / ".dotnet"
        if dotnet_root.is_dir():
            environment["DOTNET_ROOT"] = str(dotnet_root)
            environment["DOTNET_ROOT_X64"] = str(dotnet_root)
            environment["DOTNET_MULTILEVEL_LOOKUP"] = "0"
            environment["PATH"] = str(dotnet_root) + os.pathsep + environment.get("PATH", "")
            environment_overrides.update(
                {
                    "DOTNET_ROOT": str(dotnet_root),
                    "DOTNET_ROOT_X64": str(dotnet_root),
                    "DOTNET_MULTILEVEL_LOOKUP": "0",
                }
            )

        if artifact.requires_elevation and os.name == "nt":
            try:
                needs_elevation = not is_windows_administrator()
            except ElevationError as exc:
                raise ServiceError(str(exc)) from exc
            if needs_elevation:
                control_directory = create_control_directory()
                try:
                    request = {
                        "executable": self.python_executable,
                        "arguments": arguments,
                        "working_directory": str(self.project_root),
                        "environment_overrides": environment_overrides,
                        "stdin_payload": stdin_payload,
                    }
                    encoded_request = encode_request(request)
                    environment["CUSTOS_ELEVATED_CONTROL_DIR"] = str(control_directory)
                    return ProcessInvocation(
                        self.python_executable,
                        (
                            "-m",
                            "GUI.services.elevated_collector",
                            "--request-b64",
                            encoded_request,
                            "--control-dir",
                            str(control_directory),
                        ),
                        self.project_root,
                        environment,
                        None,
                    )
                except (ElevationError, OSError, TypeError, ValueError):
                    cleanup_control_directory(control_directory)
                    raise
        return ProcessInvocation(
            self.python_executable,
            tuple(arguments),
            self.project_root,
            environment,
            stdin_payload,
        )

    @staticmethod
    def _read_large_json_summary(path: Path) -> dict[str, Any] | None:
        with path.open("r", encoding="utf-8") as stream:
            buffer = ""
            position = 0

            def peek() -> str:
                nonlocal buffer, position
                if position >= len(buffer):
                    buffer = stream.read(65536)
                    position = 0
                return buffer[position] if position < len(buffer) else ""

            def take() -> str:
                nonlocal position
                value = peek()
                if value:
                    position += 1
                return value

            def whitespace() -> None:
                while peek() and peek().isspace():
                    take()

            def consume_value(capture: bool) -> Any:
                whitespace()
                first = peek()
                if not first:
                    raise json.JSONDecodeError("Unexpected end of JSON", "", 0)
                parts: list[str] = []
                in_string = False
                escaped = False
                depth = 0
                if first in "{[":
                    while True:
                        character = take()
                        if not character:
                            raise json.JSONDecodeError("Unterminated JSON value", "", 0)
                        if capture:
                            parts.append(character)
                        if in_string:
                            if escaped:
                                escaped = False
                            elif character == "\\":
                                escaped = True
                            elif character == '"':
                                in_string = False
                        elif character == '"':
                            in_string = True
                        elif character in "{[":
                            depth += 1
                        elif character in "}]":
                            depth -= 1
                            if depth == 0:
                                break
                        if capture and len(parts) > 1_000_000:
                            raise ValueError("JSON summary metadata exceeds the bounded size.")
                elif first == '"':
                    take()
                    while True:
                        character = take()
                        if not character:
                            raise json.JSONDecodeError("Unterminated JSON string", "", 0)
                        if capture and (character != '"' or escaped):
                            parts.append(character)
                        if escaped:
                            escaped = False
                        elif character == "\\":
                            escaped = True
                        elif character == '"':
                            break
                        if capture and len(parts) > 1_000_000:
                            raise ValueError("JSON summary string exceeds the bounded size.")
                else:
                    while peek() and peek() not in ",]} \t\r\n":
                        character = take()
                        if capture:
                            parts.append(character)
                    if not parts and not capture:
                        while peek() and peek() not in ",]} \t\r\n":
                            take()
                if not capture:
                    return None
                if first == '"':
                    parts.insert(0, '"')
                    parts.append('"')
                return json.loads("".join(parts))

            def selected_object(selected_keys: set[str]) -> dict[str, Any]:
                if take() != "{":
                    raise json.JSONDecodeError("Expected an object", "", 0)
                selected: dict[str, Any] = {}
                while True:
                    whitespace()
                    if peek() == "}":
                        take()
                        return selected
                    key = consume_value(True)
                    whitespace()
                    if take() != ":":
                        raise json.JSONDecodeError("Expected ':'", "", 0)
                    selected_value = consume_value(key in selected_keys)
                    if key in selected_keys:
                        selected[key] = selected_value
                    whitespace()
                    delimiter = take()
                    if delimiter == "}":
                        return selected
                    if delimiter != ",":
                        raise json.JSONDecodeError("Expected ',' or '}'", "", 0)

            whitespace()
            if take() != "{":
                return None
            header: dict[str, Any] = {}
            integrity: dict[str, Any] = {}
            diagnostics: dict[str, Any] = {}
            while True:
                whitespace()
                if peek() in ("", "}"):
                    break
                key = consume_value(True)
                whitespace()
                if take() != ":":
                    raise json.JSONDecodeError("Expected ':'", "", 0)
                if key == "data":
                    consume_value(False)
                elif key == "integrity":
                    whitespace()
                    integrity = selected_object(
                        {"verification_status", "file_count", "hash_algorithm"}
                    )
                    break
                elif key == "diagnostics":
                    whitespace()
                    diagnostics = selected_object(
                        {"errors", "warnings", "limitations"}
                    )
                    break
                elif key in {
                    "schema_version",
                    "document_type",
                    "metadata",
                    "collection",
                }:
                    header[key] = consume_value(True)
                else:
                    consume_value(False)
                whitespace()
                delimiter = take()
                if delimiter == "}":
                    break
                if delimiter != ",":
                    raise json.JSONDecodeError("Expected ',' or '}'", "", 0)

        if (
            header.get("schema_version") not in (None, "2.0")
            or header.get("document_type") not in {"artifact_data", "integrity_report"}
            or not isinstance(header.get("collection"), dict)
        ):
            return None
        collection = header["collection"]
        metadata = header.get("metadata")
        summary: dict[str, Any] = {
            "_document_type": header.get("document_type"),
            "collection_status": collection.get("status")
            or collection.get("original_status"),
        }
        if isinstance(metadata, dict):
            summary["artifact_id"] = metadata.get("artifact_id")
            summary["artifact_name"] = metadata.get("artifact_name")
        if header.get("document_type") == "integrity_report":
            summary.update(integrity)
        elif diagnostics:
            for key in ("errors", "warnings", "limitations"):
                if key in diagnostics:
                    summary[key] = diagnostics[key]
        return summary

    @staticmethod
    def _read_json_summary(path: Path) -> dict[str, Any] | None:
        if path.is_symlink() or not path.is_file():
            return None
        try:
            if path.stat().st_size > 1_000_000:
                return GuiCollectorAdapter._read_large_json_summary(path)
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError):
            return None
        if not isinstance(value, dict):
            return None
        if (
            value.get("schema_version") in (None, "2.0")
            and value.get("document_type") == "artifact_data"
        ):
            data = value.get("data")
            collection = value.get("collection")
            diagnostics = value.get("diagnostics")
            if not isinstance(data, dict) or not isinstance(collection, dict):
                return None
            summary = dict(data)
            summary["_document_type"] = "artifact_data"
            summary["collection_status"] = collection.get("status") or collection.get(
                "original_status"
            )
            if isinstance(diagnostics, dict):
                for key in ("errors", "warnings", "limitations"):
                    section = diagnostics.get(key)
                    if isinstance(section, list):
                        summary[key] = section
            return summary
        if (
            value.get("schema_version") in (None, "2.0")
            and value.get("document_type") == "integrity_report"
        ):
            integrity = value.get("integrity")
            collection = value.get("collection")
            diagnostics = value.get("diagnostics")
            metadata = value.get("metadata")
            if not isinstance(integrity, dict) or not isinstance(collection, dict):
                return None
            summary = dict(integrity)
            summary["_document_type"] = "integrity_report"
            summary["collection_status"] = collection.get("status") or collection.get(
                "original_status"
            )
            if isinstance(metadata, dict):
                summary["artifact_id"] = metadata.get("artifact_id")
                summary["artifact_name"] = metadata.get("artifact_name")
            if isinstance(diagnostics, dict):
                for key in ("errors", "warnings", "limitations"):
                    section = diagnostics.get(key)
                    if isinstance(section, list):
                        summary[key] = section
            return summary
        return value

    @classmethod
    def _summary(cls, artifact: Artifact, destination: ArtifactDestination, stdout: str) -> dict[str, Any]:
        stdout_summary: dict[str, Any] = {}
        for line in reversed(stdout.splitlines()):
            try:
                value = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(value, dict):
                stdout_summary = value
                break
        file_summaries: list[dict[str, Any]] = []
        if destination.directory.is_dir() and not destination.directory.is_symlink():
            for current, directories, filenames in os.walk(destination.directory, followlinks=False):
                directories[:] = [
                    name for name in directories
                    if not (Path(current) / name).is_symlink()
                ]
                for filename in filenames:
                    path = Path(current) / filename
                    lower_name = filename.casefold()
                    if path.suffix.casefold() != ".json":
                        continue
                    is_summary = any(
                        token in lower_name
                        for token in (
                            "summary", "result", "collection", "configuration", "metadata",
                            "inventory", "output", "jobs", "integrity",
                            "hash & timestamp report"
                        )
                    )
                    is_declared_output = path in destination.files
                    if artifact.artifact_id != "A01" and not is_summary and not is_declared_output:
                        continue
                    value = cls._read_json_summary(path)
                    if value is not None:
                        file_summaries.append(value)
        summaries = [stdout_summary, *file_summaries]
        combined = {**stdout_summary}
        status_keys = ("collection_status", "overall_status", "outcome", "status")
        status_values = {
            str(summary[key]).casefold().replace("-", "_").replace(" ", "_")
            for summary in summaries
            for key in status_keys
            if isinstance(summary.get(key), str)
        }
        failed_statuses = {
            "failed", "error", "acquisition_failed", "source_unavailable"
        }
        overall_statuses = {
            str(summary["overall_status"]).casefold().replace("-", "_").replace(" ", "_")
            for summary in summaries
            if isinstance(summary.get("overall_status"), str)
        }
        if "failed" in overall_statuses:
            status = "failed"
        elif "partial" in overall_statuses:
            status = "partial"
        elif overall_statuses & {"success", "succeeded", "source_available_empty"}:
            status = "succeeded"
        elif status_values & failed_statuses:
            status = "failed"
        elif "partial" in status_values:
            status = "partial"
        elif status_values & {
            "success", "succeeded", "collected", "completed",
            "source_available_empty"
        }:
            status = "succeeded"
        else:
            status = ""
        if status:
            combined["collection_status"] = status
        if status_values & {"verification_failed", "output_validation_failed"}:
            combined["verification_status"] = "failed"
        for key in ("error", "reason", "status_basis", "tool_exit_code", "output"):
            for summary in reversed(summaries):
                if key in summary:
                    combined[key] = summary[key]
                    break
        for key in ("errors", "limitations"):
            combined[key] = [
                item
                for summary in summaries
                for item in (summary.get(key, []) if isinstance(summary.get(key, []), list) else [])
            ]
        if any(
            str(summary.get("verification_status", "")).casefold() == "failed"
            for summary in summaries
        ):
            combined["verification_status"] = "failed"
        return combined

    @staticmethod
    def _summary_reason(summary: dict[str, Any], *, include_limitations: bool = False) -> str:
        details: list[str] = []
        for key in ("error", "reason", "status_basis"):
            value = summary.get(key)
            if isinstance(value, str) and value.strip():
                details.append(value.strip())
        for value in summary.get("errors", []):
            if isinstance(value, str) and value.strip():
                details.append(value.strip())
            elif isinstance(value, dict):
                source = value.get("source")
                message = value.get("error") or value.get("message") or value.get("reason")
                if isinstance(message, str) and message.strip():
                    details.append(
                        f"{source}: {message.strip()}"
                        if isinstance(source, str) and source.strip()
                        else message.strip()
                    )
        if include_limitations:
            for value in summary.get("limitations", []):
                if isinstance(value, str) and value.strip():
                    details.append(value.strip())
                elif isinstance(value, dict):
                    message = value.get("description") or value.get("reason") or value.get("message")
                    if isinstance(message, str) and message.strip():
                        details.append(message.strip())
        unique: list[str] = []
        for detail in details:
            if detail not in unique:
                unique.append(detail)
            if len(unique) == 3:
                break
        return " ".join(unique)[:600]

    @staticmethod
    def _collection_error_details(
        destination: ArtifactDestination,
    ) -> tuple[int, str, tuple[str, ...]]:
        total = 0
        kinds: Counter[str] = Counter()
        issues: list[str] = []
        for path in destination.files:
            if path.suffix.casefold() != ".json":
                continue
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                issues.append(f"Could not inspect collection errors in {path.name}: {exc}")
                continue
            if not isinstance(value, dict):
                continue
            if (
                value.get("schema_version") in (None, "2.0")
                and value.get("document_type") == "artifact_data"
            ):
                data = value.get("data")
                diagnostics = value.get("diagnostics")
                errors = data.get("collection_errors") if isinstance(data, dict) else None
                if not isinstance(errors, (list, int)) and isinstance(diagnostics, dict):
                    errors = diagnostics.get("errors")
            else:
                errors = value.get("collection_errors")
            if isinstance(errors, list):
                total += len(errors)
                for error in errors:
                    if isinstance(error, dict):
                        error_type = error.get("error_type")
                        if isinstance(error_type, str) and error_type.strip():
                            kinds[error_type.strip()] += 1
            elif isinstance(errors, int) and errors > 0:
                total += errors
        detail = ", ".join(f"{kind} {count:,}" for kind, count in kinds.most_common(3))
        return total, detail, tuple(issues)

    @staticmethod
    def _validate_destination(destination: ArtifactDestination) -> str:
        if destination.files:
            for path in destination.files:
                if path.is_symlink() or not path.is_file():
                    return f"Expected output file was not created: {path}"
                try:
                    if path.stat().st_size == 0:
                        return f"Expected output file is empty: {path}"
                    with path.open("rb") as handle:
                        handle.read(1)
                except OSError as exc:
                    return f"Expected output file is unreadable: {path}: {exc}"
            return ""
        if destination.directory.is_symlink() or not destination.directory.is_dir():
            return f"Expected result directory was not created: {destination.directory}"
        found_file = False
        for current, directories, filenames in os.walk(destination.directory, followlinks=False):
            directories[:] = [
                name for name in directories if not (Path(current) / name).is_symlink()
            ]
            for filename in filenames:
                path = Path(current) / filename
                if path.is_symlink():
                    return f"Collector created a symbolic-link output: {path}"
                try:
                    if not path.is_file() or path.stat().st_size == 0:
                        continue
                    with path.open("rb") as handle:
                        handle.read(1)
                except OSError as exc:
                    return f"Collector output is unreadable: {path}: {exc}"
                found_file = True
        return "" if found_file else f"No output files were created under {destination.directory}."

    def interpret_result(
        self,
        artifact: Artifact,
        destination: ArtifactDestination,
        exit_code: int,
        stdout: str,
        stderr: str,
        *,
        crashed: bool = False,
        failed_to_start: bool = False,
    ) -> CollectionResult:
        if failed_to_start:
            return CollectionResult("failed_to_start", "Collector process failed to start.")
        if exit_code == UAC_CANCELLED_EXIT_CODE:
            return CollectionResult(
                "cancelled",
                "Windows UAC approval was cancelled; no collection was started.",
            )
        if crashed:
            return CollectionResult("failed", f"Collector process crashed (exit code {exit_code}).")

        summary = self._summary(artifact, destination, stdout)
        report_status = str(summary.get("collection_status", "")).casefold()
        outcome = str(summary.get("outcome", "")).casefold()
        summary_reason = self._summary_reason(
            summary,
            include_limitations=report_status == "partial" or outcome == "partial",
        )
        if report_status == "failed" or outcome == "failed":
            if artifact.artifact_id == "A93":
                verified_report = self._a93_integrity_verified(destination.directory)
                if verified_report:
                    return CollectionResult(
                        "partial",
                        "Microsoft Defender metadata outputs were saved and verified; optional Defender fields or channels were unavailable.",
                    )
            return CollectionResult(
                "failed",
                summary_reason or f"Collector reported failure (exit code {exit_code}).",
            )
        if summary.get("verification_status") == "failed":
            return CollectionResult(
                "output_validation_failed",
                summary_reason or "Collector output integrity validation failed.",
            )
        if report_status == "partial" or outcome == "partial":
            error_count = summary.get("collection_errors")
            output_error_count, error_types, detail_issues = self._collection_error_details(destination)
            if not isinstance(error_count, int) or error_count == 0:
                error_count = output_error_count
            count_text = f"; {error_count:,} collection errors" if isinstance(error_count, int) and error_count else ""
            if error_types:
                count_text += f" ({error_types})"
            if detail_issues:
                count_text += "; " + "; ".join(detail_issues)
            details = [summary_reason, count_text.strip("; "), *detail_issues]
            detail = "; ".join(item for item in details if item)
            return CollectionResult(
                "partial",
                f"{detail or f'Collector returned partial results (exit code {exit_code})'}. "
                "Output files were retained.",
            )
        if exit_code != 0:
            if artifact.artifact_id == "A93":
                verified_report = self._a93_integrity_verified(destination.directory)
                if verified_report:
                    return CollectionResult(
                        "partial",
                        "Microsoft Defender metadata outputs were saved and verified; optional Defender fields or channels were unavailable.",
                    )
            if report_status in {"success", "succeeded", "collected", "completed", "source_available_empty"}:
                return CollectionResult("succeeded")
            detail = stderr.strip() or stdout.strip() or summary_reason
            if len(detail) > 500:
                detail = detail[-500:]
            return CollectionResult(
                "failed",
                f"Collector returned exit code {exit_code}."
                + (f" {detail}" if detail else ""),
            )
        if artifact.artifact_id == "A01":
            ram_image_error = self._validate_ram_image(summary, destination)
            if ram_image_error:
                return CollectionResult("output_validation_failed", ram_image_error)
        output_error = self._validate_destination(destination)
        if output_error:
            return CollectionResult("output_validation_failed", output_error)
        return CollectionResult("succeeded")

    @classmethod
    def _a93_integrity_verified(cls, output_directory: Path) -> bool:
        expected_names = {
            build_output_filename(
                "A93",
                "Microsoft Defender Metadata",
                "integrity",
            ).casefold(),
            legacy_output_filename(
                "A93",
                "Microsoft Defender Metadata",
                "integrity",
            ).casefold(),
        }
        candidates = [
            path
            for path in output_directory.iterdir()
            if path.is_file()
            and not path.is_symlink()
            and (
                path.name.casefold() in expected_names
                or path.name.casefold().endswith("hash & timestamp report.json")
            )
        ]
        if len(candidates) != 1:
            return False
        summary = cls._read_json_summary(candidates[0])
        return (
            isinstance(summary, dict)
            and summary.get("artifact_id") == "A93"
            and str(summary.get("verification_status", "")).casefold() == "verified"
        )

    @staticmethod
    def _validate_ram_image(summary: dict[str, Any], destination: ArtifactDestination) -> str:
        output = summary.get("output")
        if not isinstance(output, dict) or str(output.get("format", "")).casefold() != "raw":
            return "A01 collection result did not identify a raw RAM image."
        image_path_value = output.get("image_path") if isinstance(output, dict) else None
        if not isinstance(image_path_value, str) or not image_path_value.strip():
            return "A01 collection result did not declare a RAM image path."
        image_path = Path(image_path_value)
        if not image_path.is_absolute():
            image_path = destination.directory / image_path
        try:
            resolved_directory = destination.directory.resolve(strict=True)
            resolved_image = image_path.resolve(strict=True)
        except OSError as exc:
            return f"A01 RAM image could not be found at the collector-declared path: {exc}"
        cursor = image_path
        while cursor != destination.directory:
            if cursor.is_symlink():
                return "A01 collector-declared RAM image path contains a symbolic link."
            if cursor.parent == cursor:
                break
            cursor = cursor.parent
        if image_path.is_symlink() or not resolved_image.is_relative_to(resolved_directory):
            return "A01 collector-declared RAM image is outside its result directory or is a symbolic link."
        if resolved_image.suffix.casefold() != ".raw":
            return f"A01 collector-declared RAM image has an unsupported format: {resolved_image.name}"
        if not resolved_image.is_file():
            return f"A01 collector-declared RAM image is not a regular file: {resolved_image}"
        try:
            if resolved_image.stat().st_size <= 0:
                return f"A01 collector-declared RAM image is empty: {resolved_image}"
        except OSError as exc:
            return f"Could not inspect A01 RAM image metadata: {exc}"
        if summary.get("tool_exit_code") != 0:
            return "A01 did not report WinPmem exit code 0; the RAM image is not considered successful."
        if str(summary.get("collection_status", "")).casefold() not in {"success", "succeeded"}:
            return "A01 did not report a successful collection status for the RAM image."
        return ""

    @staticmethod
    def request_cancel(control_directory: Path) -> None:
        try:
            request_cancellation(control_directory)
        except ElevationError as exc:
            raise ServiceError(str(exc)) from exc

    @staticmethod
    def cleanup_invocation(control_directory: Path) -> None:
        try:
            cleanup_control_directory(control_directory)
        except ElevationError as exc:
            raise ServiceError(str(exc)) from exc


class GuiRunStore:
    def __init__(self, database: Database, audit: AuditService, registry: ArtifactRegistry) -> None:
        self.database = database
        self.audit = audit
        self.registry = registry

    @staticmethod
    def _reject_symlink(path: Path, label: str) -> None:
        if path.is_symlink():
            raise ServiceError(f"{label} cannot be a symbolic link: {path}")

    def create_run(
        self,
        case: CaseRecord,
        plan: AcquisitionPlan,
        layout: RunLayout,
        *,
        storage_confirmed: bool,
        prerequisite_dependents: dict[str, tuple[str, ...]] | None = None,
        prerequisites_only: bool = False,
    ) -> Path:
        if layout.requires_storage_confirmation and not storage_confirmed:
            raise ServiceError("The legacy case storage-layout change has not been confirmed.")
        if layout.run_path.exists() or layout.run_path.is_symlink():
            raise ServiceError(f"The run destination already exists; no files were overwritten: {layout.run_path}")
        prerequisite_ids = tuple(layout.prerequisite_destinations)
        if not plan.scheduled_ids and not prerequisite_ids:
            raise ServiceError("The reviewed plan has no collector or prerequisite jobs.")
        if any(artifact_id not in layout.destinations for artifact_id in plan.scheduled_ids):
            raise ServiceError("The reviewed plan has an incomplete output destination map.")
        if prerequisites_only and not prerequisite_ids:
            raise ServiceError("A prerequisite-only run requires at least one prerequisite job.")

        collected_root = layout.case_root.parent
        self._reject_symlink(collected_root, "Collected Artifacts")
        self._reject_symlink(layout.case_root, "Case destination")
        if layout.case_root == case.storage_path.resolve() and not layout.case_root.is_dir():
            raise ServiceError(f"Existing case storage is missing: {layout.case_root}")
        if not layout.case_root.exists():
            layout.case_root.mkdir(parents=True, exist_ok=False)
            _write_case_metadata(case, layout.storage_parent, _case_json_path(layout.case_root))
        elif not _case_metadata_matches(layout.case_root, case.case_id):
            raise ServiceError(
                f"The intended case destination exists but does not identify this case: {layout.case_root}"
            )

        logs_root = layout.case_root / "logs"
        acquisitions_root = layout.case_root / "acquisitions"
        log_path = logs_root / f"{layout.run_path.name}.log"
        if log_path.exists() or log_path.is_symlink():
            raise ServiceError(
                f"The acquisition log already exists and will not be overwritten: {log_path}"
            )
        for path, label in ((logs_root, "Case logs"), (acquisitions_root, "Acquisitions")):
            self._reject_symlink(path, label)
            path.mkdir(exist_ok=True)
        layout.run_path.mkdir(exist_ok=False)
        if prerequisite_ids:
            prerequisite_root = layout.run_path / "Prerequisite Artifact Result"
            self._reject_symlink(prerequisite_root, "Prerequisite result directory")
            prerequisite_root.mkdir(exist_ok=False)
        created_directories: set[Path] = set()
        destinations = (
            tuple(layout.prerequisite_destinations.values())
            if prerequisites_only
            else (*layout.destinations.values(), *layout.prerequisite_destinations.values())
        )
        for destination in destinations:
            if destination.directory in created_directories:
                continue
            created_directories.add(destination.directory)
            self._reject_symlink(destination.directory, "Artifact result directory")
            destination.directory.mkdir(exist_ok=False)

        now = utc_now()
        prerequisite_dependents = prerequisite_dependents or {}
        normal_job_ids = (
            ()
            if prerequisites_only
            else tuple(
                item
                for item in plan.scheduled_ids
                if item not in layout.prerequisite_destinations
            )
        )
        blocked_jobs = (
            []
            if prerequisites_only
            else [
                {"artifact_id": item.artifact_id, "reason": item.reason}
                for item in plan.blocked
            ]
        )
        run_metadata = {
            "schema_version": 1,
            "run_id": layout.run_id,
            "run_reference": layout.run_path.name,
            "case_id": case.case_id,
            "profile": plan.profile,
            "status": "queued",
            "created_at": now,
            "storage_parent": str(layout.storage_parent),
            "case_path": str(layout.case_root),
            "run_path": str(layout.run_path),
            "selected_artifacts": [
                {"artifact_id": item, "artifact_name": self.registry.by_id[item].name}
                for item in plan.selected_ids
            ],
            "required_prerequisite_jobs": [
                {
                    "artifact_id": artifact_id,
                    "artifact_name": self.registry.by_id[artifact_id].name,
                    "destination": str(destination.directory),
                    "output_files": [],
                    "required_by": list(prerequisite_dependents.get(artifact_id, ())),
                    "status": "queued",
                    "input_paths": {},
                }
                for artifact_id, destination in layout.prerequisite_destinations.items()
            ],
            "scheduled_jobs": [
                {
                    "artifact_id": item,
                    "artifact_name": self.registry.by_id[item].name,
                    "destination": str(layout.destinations[item].directory),
                    "output_files": [str(path) for path in layout.destinations[item].files],
                    "status": (
                        "waiting_for_prerequisite"
                        if item in layout.prerequisite_destinations
                        else "queued"
                    ),
                    "prerequisite_inputs": {},
                }
                for item in normal_job_ids
            ],
            "blocked": blocked_jobs,
            "warnings": list(plan.warnings),
        }
        run_json = layout.run_path / "run.json"
        with run_json.open("x", encoding="utf-8", newline="\n") as handle:
            json.dump(run_metadata, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
        with log_path.open("x", encoding="utf-8", newline="\n"):
            pass

        try:
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO runs
                       (run_id, case_id, profile, selected_json, scheduled_json, blocked_json,
                        status, output_path, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?)""",
                    (
                        layout.run_id,
                        case.case_id,
                        plan.profile,
                        json.dumps(plan.selected_ids),
                        json.dumps(normal_job_ids),
                        json.dumps(blocked_jobs),
                        str(layout.run_path),
                        now,
                    ),
                )
                for sequence, artifact_id in enumerate(normal_job_ids):
                    artifact = self.registry.by_id[artifact_id]
                    connection.execute(
                        """INSERT INTO run_jobs
                           (run_id, artifact_id, artifact_name, sequence, status)
                           VALUES (?, ?, ?, ?, 'queued')""",
                        (layout.run_id, artifact_id, artifact.name, sequence),
                    )
                self.audit.record(
                    "acquisition.queued",
                    case_id=case.case_id,
                    run_id=layout.run_id,
                    details={
                        "profile": plan.profile,
                        "selected": plan.selected_ids,
                        "scheduled": normal_job_ids,
                        "required_prerequisites": prerequisite_ids,
                        "blocked": run_metadata["blocked"],
                        "storage_parent": str(layout.storage_parent),
                        "run_path": str(layout.run_path),
                        "destinations": {
                            artifact_id: str(destination.directory)
                            for artifact_id, destination in layout.destinations.items()
                        },
                        "warnings": plan.warnings,
                    },
                    connection=connection,
                )
        except Exception:
            raise
        return layout.run_path

    def update_prerequisite_blockers(
        self,
        run_id: str,
        run_path: Path,
        plan: AcquisitionPlan,
    ) -> None:
        metadata = self._read_manifest(run_path)
        if metadata.get("run_id") != run_id:
            raise ServiceError("The prerequisite review does not match the reserved run.")
        if metadata.get("status") not in {"prerequisites_collected", "failed", "cancelled"}:
            raise ServiceError("The prerequisite phase has not finished for this run.")
        selected_ids = tuple(
            item.get("artifact_id")
            for item in metadata.get("selected_artifacts", [])
            if isinstance(item, dict) and isinstance(item.get("artifact_id"), str)
        )
        if metadata.get("profile") != plan.profile or selected_ids != plan.selected_ids:
            raise ServiceError("The refreshed prerequisite plan does not match the reserved selection.")
        blocked = [
            {"artifact_id": item.artifact_id, "reason": item.reason}
            for item in plan.blocked
        ]
        metadata["blocked"] = blocked
        self._write_manifest(run_path, metadata)
        with self.database.transaction() as connection:
            cursor = connection.execute(
                "UPDATE runs SET blocked_json=? WHERE run_id=?",
                (json.dumps(blocked), run_id),
            )
            if cursor.rowcount != 1:
                raise ServiceError(f"Run {run_id} could not be updated with its prerequisite review.")

    def mark_prerequisite_started(
        self,
        run_id: str,
        run_path: Path,
        artifact_id: str,
    ) -> None:
        metadata = self._read_manifest(run_path)
        for job in metadata.get("required_prerequisite_jobs", []):
            if job.get("artifact_id") == artifact_id:
                job.update(status="running", started_at=utc_now())
                break
        else:
            raise ServiceError(f"Run metadata does not contain prerequisite job {artifact_id}.")
        self._write_manifest(run_path, metadata)
        self.audit.record(
            "prerequisite.started",
            run_id=run_id,
            details={"artifact_id": artifact_id},
        )

    def finish_prerequisite_job(
        self,
        run_id: str,
        run_path: Path,
        artifact_id: str,
        status: str,
        exit_code: int | None,
        log_text: str,
        error_text: str,
    ) -> None:
        if status not in {
            "succeeded", "partial", "failed", "failed_to_start",
            "output_validation_failed", "cancelled",
        }:
            raise ServiceError(f"Invalid prerequisite completion status: {status}")
        metadata = self._read_manifest(run_path)
        for job in metadata.get("required_prerequisite_jobs", []):
            if job.get("artifact_id") == artifact_id:
                job.update(
                    status=status,
                    completed_at=utc_now(),
                    exit_code=exit_code,
                    log_text=log_text[-100_000:],
                    error=error_text,
                )
                break
        else:
            raise ServiceError(f"Run metadata does not contain prerequisite job {artifact_id}.")
        self._write_manifest(run_path, metadata)
        self.audit.record(
            f"prerequisite.{status}",
            severity=(
                "error"
                if status in {"failed", "failed_to_start", "output_validation_failed"}
                else "warning"
                if status in {"partial", "cancelled"}
                else "info"
            ),
            run_id=run_id,
            details={
                "artifact_id": artifact_id,
                "exit_code": exit_code,
                "error": error_text,
            },
        )

    def record_prerequisite_validation(
        self,
        run_path: Path,
        artifact_id: str,
        dependent_id: str,
        *,
        input_paths: dict[str, Path] | None = None,
        error: str = "",
    ) -> None:
        metadata = self._read_manifest(run_path)
        for job in metadata.get("required_prerequisite_jobs", []):
            if job.get("artifact_id") != artifact_id:
                continue
            if input_paths:
                job.setdefault("dependent_input_paths", {})[dependent_id] = {
                    key: str(path) for key, path in input_paths.items()
                }
            if error:
                job.setdefault("dependent_errors", {})[dependent_id] = error
            break
        else:
            raise ServiceError(f"Run metadata does not contain prerequisite job {artifact_id}.")
        self._write_manifest(run_path, metadata)

    def finish_prerequisite_phase(
        self,
        run_id: str,
        run_path: Path,
        status: str,
        error_summary: str = "",
    ) -> None:
        if status not in {"prerequisites_collected", "failed", "cancelled"}:
            raise ServiceError(f"Invalid prerequisite phase status: {status}")
        completed_at = None if status == "prerequisites_collected" else utc_now()
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE runs SET status=?, completed_at=?, error_summary=? WHERE run_id=?",
                (status, completed_at, error_summary, run_id),
            )
            self.audit.record(
                f"acquisition.{status}",
                severity="error" if status == "failed" else "info",
                run_id=run_id,
                details={"error": error_summary},
                connection=connection,
            )
        self.update_manifest(
            run_path,
            {
                "status": status,
                "completed_at": completed_at,
                "error_summary": error_summary,
            },
        )

    def update_run_plan(
        self,
        run_id: str,
        run_path: Path,
        plan: AcquisitionPlan,
        layout: RunLayout,
        prerequisite_inputs: dict[str, dict[str, Path]],
    ) -> None:
        if layout.run_id != run_id or layout.run_path != run_path:
            raise ServiceError("The reviewed plan does not match the reserved prerequisite run.")
        runnable = set(plan.scheduled_ids).union(plan.fulfilled_ids)
        ordered_ids = tuple(item for item in plan.selected_ids if item in runnable)
        if not ordered_ids:
            raise ServiceError("The reviewed plan has no ready selected-artifact jobs.")
        metadata = self._read_manifest(run_path)
        prerequisite_jobs = {
            item.get("artifact_id"): item
            for item in metadata.get("required_prerequisite_jobs", [])
            if isinstance(item, dict)
        }

        for artifact_id in ordered_ids:
            destination = layout.destinations[artifact_id]
            self._reject_symlink(destination.directory, "Artifact result directory")
            if not destination.directory.exists():
                destination.directory.mkdir(exist_ok=False)

        selected_jobs: list[dict[str, Any]] = []
        job_rows: list[tuple[str, str, str | None, str | None, int | None, str, str]] = []
        for sequence, artifact_id in enumerate(ordered_ids):
            artifact = self.registry.by_id[artifact_id]
            destination = layout.destinations[artifact_id]
            if artifact_id in plan.fulfilled_ids:
                prerequisite = prerequisite_jobs.get(artifact_id)
                if prerequisite is None or prerequisite.get("status") not in {"succeeded", "partial"}:
                    raise ServiceError(
                        f"Selected prerequisite artifact {artifact_id} was not validated in this run."
                    )
                status = prerequisite["status"]
                started_at = prerequisite.get("started_at")
                completed_at = prerequisite.get("completed_at")
                exit_code = prerequisite.get("exit_code")
                error = prerequisite.get("error", "")
                log_text = prerequisite.get("log_text", "")
            else:
                status = "queued"
                started_at = completed_at = exit_code = None
                error = ""
                log_text = ""
            input_paths = {
                key: str(value)
                for key, value in prerequisite_inputs.get(artifact_id, {}).items()
            }
            selected_jobs.append(
                {
                    "artifact_id": artifact_id,
                    "artifact_name": artifact.name,
                    "destination": str(destination.directory),
                    "output_files": [str(path) for path in destination.files],
                    "status": status,
                    "prerequisite_inputs": input_paths,
                }
            )
            job_rows.append(
                (artifact_id, status, started_at, completed_at, exit_code, log_text, error)
            )

        metadata["profile"] = plan.profile
        metadata["status"] = "queued"
        metadata["completed_at"] = None
        metadata["error_summary"] = ""
        metadata["scheduled_jobs"] = selected_jobs
        metadata["blocked"] = [
            {"artifact_id": item.artifact_id, "reason": item.reason}
            for item in plan.blocked
        ]
        for job in metadata.get("required_prerequisite_jobs", []):
            artifact_id = job.get("artifact_id")
            for dependent_id, inputs in prerequisite_inputs.items():
                if artifact_id in inputs:
                    job.setdefault("dependent_input_paths", {})[dependent_id] = {
                        key: str(value) for key, value in inputs.items()
                    }
        self._write_manifest(run_path, metadata)

        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE runs SET profile=?, scheduled_json=?, blocked_json=?, "
                "status='queued', completed_at=NULL, error_summary='' WHERE run_id=?",
                (
                    plan.profile,
                    json.dumps(ordered_ids),
                    json.dumps(metadata["blocked"]),
                    run_id,
                ),
            )
            for sequence, (
                artifact_id,
                status,
                started_at,
                completed_at,
                exit_code,
                log_text,
                error,
            ) in enumerate(job_rows):
                existing = connection.execute(
                    "SELECT 1 FROM run_jobs WHERE run_id=? AND artifact_id=?",
                    (run_id, artifact_id),
                ).fetchone()
                if existing:
                    continue
                artifact = self.registry.by_id[artifact_id]
                connection.execute(
                    """INSERT INTO run_jobs
                       (run_id, artifact_id, artifact_name, sequence, status, started_at,
                        completed_at, exit_code, log_text, error_text)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        run_id,
                        artifact_id,
                        artifact.name,
                        sequence,
                        status,
                        started_at,
                        completed_at,
                        exit_code,
                        (log_text + error)[-100_000:],
                        error,
                    ),
                )
            self.audit.record(
                "acquisition.plan_ready",
                run_id=run_id,
                details={
                    "scheduled": ordered_ids,
                    "prerequisite_inputs": {
                        dependent_id: {
                            key: str(value) for key, value in paths.items()
                        }
                        for dependent_id, paths in prerequisite_inputs.items()
                    },
                },
                connection=connection,
            )

    def mark_prerequisite_phase_started(self, run_id: str, run_path: Path) -> None:
        started_at = utc_now()
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE runs SET status='running', started_at=? WHERE run_id=?",
                (started_at, run_id),
            )
            self.audit.record(
                "acquisition.prerequisites_started",
                run_id=run_id,
                details={"phase": "prerequisite_collection"},
                connection=connection,
            )
        self.update_manifest(
            run_path,
            {"status": "running", "prerequisite_phase_started_at": started_at},
        )

    def mark_run_started(self, run_id: str, run_path: Path) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE runs SET status='running', started_at=? WHERE run_id=?",
                (utc_now(), run_id),
            )
            self.audit.record("acquisition.started", run_id=run_id, severity="info", connection=connection)
        self.update_manifest(run_path, {"status": "running", "started_at": utc_now()})

    def mark_job_started(self, run_id: str, artifact_id: str) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE run_jobs SET status='running', started_at=? WHERE run_id=? AND artifact_id=?",
                (utc_now(), run_id, artifact_id),
            )
            self.audit.record(
                "artifact.started",
                run_id=run_id,
                details={"artifact_id": artifact_id},
                connection=connection,
            )

    def finish_job(
        self,
        run_id: str,
        artifact_id: str,
        status: str,
        exit_code: int | None,
        log_text: str,
        error_text: str = "",
    ) -> None:
        if status not in {
            "succeeded", "partial", "failed", "preflight_blocked", "failed_to_start",
            "output_validation_failed", "cancelled"
        }:
            raise ServiceError(f"Invalid GUI job completion status: {status}")
        with self.database.transaction() as connection:
            connection.execute(
                """UPDATE run_jobs
                   SET status=?, completed_at=?, exit_code=?, log_text=?, error_text=?
                   WHERE run_id=? AND artifact_id=?""",
                (status, utc_now(), exit_code, log_text[-100_000:], error_text, run_id, artifact_id),
            )
            self.audit.record(
                f"artifact.{status}",
                severity="error" if status in {
                    "failed", "preflight_blocked", "failed_to_start", "output_validation_failed"
                } else (
                    "warning" if status in {"partial", "cancelled"} else "info"
                ),
                run_id=run_id,
                details={"artifact_id": artifact_id, "exit_code": exit_code, "error": error_text},
                connection=connection,
            )

    def finish_run(self, run_id: str, run_path: Path, status: str, error_summary: str = "") -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE runs SET status=?, completed_at=?, error_summary=? WHERE run_id=?",
                (status, utc_now(), error_summary, run_id),
            )
            self.audit.record(
                f"acquisition.{status}",
                severity="error" if status in {"partial", "failed"} else "info",
                run_id=run_id,
                details={"error": error_summary},
                connection=connection,
            )
        self.update_manifest(
            run_path,
            {"status": status, "completed_at": utc_now(), "error_summary": error_summary},
        )

    def update_job_manifest(self, run_path: Path, artifact_id: str, status: str, error: str) -> None:
        metadata = self._read_manifest(run_path)
        for job in metadata["scheduled_jobs"]:
            if job["artifact_id"] == artifact_id:
                job["status"] = status
                job["error"] = error
                break
        self._write_manifest(run_path, metadata)

    def update_manifest(self, run_path: Path, values: dict[str, Any]) -> None:
        metadata = self._read_manifest(run_path)
        metadata.update(values)
        self._write_manifest(run_path, metadata)

    def record_prerequisite_publication(
        self,
        run_path: Path,
        artifact_id: str,
        publication: dict[str, Any],
    ) -> None:
        metadata = self._read_manifest(run_path)
        publications = metadata.get("prerequisite_publications", {})
        if not isinstance(publications, dict):
            raise ServiceError("Run prerequisite publication metadata is malformed.")
        publications[artifact_id] = publication
        metadata["prerequisite_publications"] = publications
        self._write_manifest(run_path, metadata)

    @staticmethod
    def _read_manifest(run_path: Path) -> dict[str, Any]:
        path = run_path / "run.json"
        if run_path.is_symlink() or path.is_symlink():
            raise ServiceError(f"Run metadata cannot be read through a symbolic link: {path}")
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ServiceError(f"Could not read run metadata at {path}: {exc}") from exc
        if not isinstance(value, dict):
            raise ServiceError(f"Run metadata is malformed: {path}")
        return value

    @staticmethod
    def _write_manifest(run_path: Path, metadata: dict[str, Any]) -> None:
        path = run_path / "run.json"
        temporary = run_path / f".run-{uuid.uuid4().hex}.tmp"
        if run_path.is_symlink() or path.is_symlink() or temporary.exists():
            raise ServiceError(f"Run metadata path is unsafe: {path}")
        try:
            with temporary.open("x", encoding="utf-8", newline="\n") as handle:
                json.dump(metadata, handle, ensure_ascii=False, indent=2)
                handle.write("\n")
            temporary.replace(path)
        except OSError as exc:
            if temporary.exists() and not temporary.is_symlink():
                temporary.unlink()
            raise ServiceError(f"Could not update run metadata at {path}: {exc}") from exc

    @staticmethod
    def append_log(run_path: Path, line: str) -> None:
        try:
            metadata = GuiRunStore._read_manifest(run_path)
            case_root = Path(metadata["case_path"])
            run_reference = metadata.get("run_reference")
            if run_reference is None:
                log_name = f"RUN-{metadata['run_id']}.log"
            elif (
                not isinstance(run_reference, str)
                or not run_reference
                or Path(run_reference).name != run_reference
            ):
                raise ServiceError("The run log reference is invalid.")
            else:
                log_name = f"{run_reference}.log"
            log_path = case_root / "logs" / log_name
            if log_path.is_symlink():
                raise ServiceError(f"Run log cannot be a symbolic link: {log_path}")
            with log_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(line)
                if not line.endswith("\n"):
                    handle.write("\n")
        except (KeyError, OSError) as exc:
            raise ServiceError(f"Could not append to the run log: {exc}") from exc
