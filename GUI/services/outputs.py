from __future__ import annotations

import json
import os
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from GUI.services.core import ArtifactRegistry, Database, ServiceError
from GUI.services.prerequisite_publication import (
    MIRROR_MANIFEST,
    is_verified_prerequisite_mirror,
)


_PREREQUISITE_REPORT_DISPLAY_NAMES = {
    ("A08", "a08_registry_hives_manifest.json"): "Registry Hives - Manifest.json",
    ("A08", "a08 - registry hives - manifest.json"): "Registry Hives - Manifest.json",
    ("A08", "registry hives - manifest.json"): "Registry Hives - Manifest.json",
    ("A08", "registry hive_output.json"): "Registry Hives - Manifest.json",
    ("A09", "a09_windows_event_logs_exports.json"): "Windows Event Logs - Exports.json",
    ("A09", "a09 - windows event logs - exports.json"): "Windows Event Logs - Exports.json",
    ("A09", "windows event logs - exports.json"): "Windows Event Logs - Exports.json",
    ("A09", "windows event logs_output.json"): "Windows Event Logs - Exports.json",
}


_EXTENDED_PATH_PREFIX = "\\\\?\\"
_EXTENDED_UNC_PREFIX = "\\\\?\\UNC\\"


def _io_path(path: Path) -> Path:
    if os.name != "nt":
        return path
    absolute = os.path.abspath(os.fspath(path))
    if absolute.startswith(_EXTENDED_PATH_PREFIX):
        return Path(absolute)
    if absolute.startswith("\\\\"):
        return Path(_EXTENDED_UNC_PREFIX + absolute[2:])
    return Path(_EXTENDED_PATH_PREFIX + absolute)


def _logical_path(path: Path | str) -> Path:
    value = os.fsdecode(path)
    if value[: len(_EXTENDED_UNC_PREFIX)].casefold() == _EXTENDED_UNC_PREFIX.casefold():
        value = "\\\\" + value[len(_EXTENDED_UNC_PREFIX) :]
    elif value.startswith(_EXTENDED_PATH_PREFIX):
        value = value[len(_EXTENDED_PATH_PREFIX) :]
    return Path(value)


def _resolve_path(path: Path, *, strict: bool = False) -> Path:
    return _logical_path(_io_path(path).resolve(strict=strict))


def _is_symlink(path: Path) -> bool:
    return _io_path(path).is_symlink()


def _path_exists(path: Path) -> bool:
    return _io_path(path).exists()


def _path_error(action: str, path: Path, error: OSError) -> str:
    winerror = getattr(error, "winerror", None)
    if isinstance(error, PermissionError) or winerror in (5, 32, 1314):
        return f"Access denied while {action} {path}: {error}"
    if isinstance(error, FileNotFoundError) or winerror in (2, 3):
        return f"Recorded evidence path is missing while {action}: {path}: {error}"
    return f"Could not {action} {path}: {error}"


@dataclass(frozen=True)
class OutputFile:
    path: Path
    size: int
    modified_at: float
    created_at: float | None = None
    artifact_id: str | None = None
    artifact_name: str | None = None
    display_label: str = ""
    status: str | None = None
    acquisition_status: str | None = None
    error_text: str = ""
    is_directory: bool = False


class OutputDiscoveryService:
    PREVIEW_LIMIT = 128 * 1024
    PREVIEW_SUFFIXES = {".txt", ".json", ".log", ".csv"}

    def __init__(self, database: Database, registry: ArtifactRegistry | None = None) -> None:
        self.database = database
        self.registry = registry
        self._result_directories = (
            {
                directory.casefold(): artifact
                for artifact in registry.artifacts
                for directory in (
                    f"{artifact.artifact_id} - {artifact.name}",
                    f"{artifact.name}_Result",
                    f"{artifact.artifact_id} {artifact.name}_Result",
                    f"{artifact.artifact_id} - {artifact.name}_Result",
                )
            }
            if registry is not None
            else {}
        )

    def list_cases(self) -> list[sqlite3.Row]:
        with self.database.connect() as connection:
            return list(connection.execute("SELECT case_id, name FROM cases ORDER BY name COLLATE NOCASE"))

    def list_runs(self, case_id: str) -> list[sqlite3.Row]:
        with self.database.connect() as connection:
            return list(
                connection.execute(
                    "SELECT run_id, profile, status, output_path, created_at, started_at FROM runs "
                    "WHERE case_id=? ORDER BY created_at DESC",
                    (case_id,),
                )
            )

    @staticmethod
    def _artifact_root(run_path: Path) -> Path:
        if _is_symlink(run_path):
            raise ServiceError("The selected run directory is a symbolic link.")
        run_root = _resolve_path(run_path)
        artifacts_entry = run_path / "artifacts"
        if _is_symlink(artifacts_entry):
            raise ServiceError("The run's artifacts directory is a symbolic link.")
        root = _resolve_path(artifacts_entry) if _path_exists(artifacts_entry) else run_root
        if not root.is_relative_to(run_root):
            raise ServiceError("The selected run's output directory resolves outside the run.")
        return root

    def list_files(
        self,
        run_path: Path,
        search: str = "",
        *,
        run_id: str | None = None,
    ) -> list[OutputFile]:
        root = self._artifact_root(run_path)
        needle = search.strip().casefold()
        job_statuses: dict[str, sqlite3.Row] = {}
        prerequisite_statuses: dict[str, dict[str, str]] = {}
        selected_artifact_ids: set[str] = set()
        metadata_path = run_path / "run.json"
        metadata_io_path = _io_path(metadata_path)
        metadata: dict[str, Any] = {}
        if not _is_symlink(metadata_path) and metadata_io_path.is_file():
            try:
                loaded_metadata = json.loads(metadata_io_path.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                loaded_metadata = {}
            if isinstance(loaded_metadata, dict):
                metadata = loaded_metadata
                selected_artifact_ids = {
                    str(item["artifact_id"])
                    for item in metadata.get("selected_artifacts", [])
                    if isinstance(item, dict) and item.get("artifact_id")
                }
                prerequisite_statuses = {
                    str(item["artifact_id"]): {
                        "status": str(item.get("status", "")),
                        "error_text": str(item.get("error", "")),
                    }
                    for item in metadata.get("required_prerequisite_jobs", [])
                    if isinstance(item, dict) and item.get("artifact_id")
                }
        if run_id:
            with self.database.connect() as connection:
                job_statuses = {
                    row["artifact_id"]: row
                    for row in connection.execute(
                        "SELECT artifact_id, artifact_name, status, error_text "
                        "FROM run_jobs WHERE run_id=?",
                        (run_id,),
                    )
                }
        mirrored_prerequisite_paths: set[Path] = set()
        mirror_manifest_paths: set[Path] = set()
        if self.registry is not None:
            for artifact_id in ("A08", "A09"):
                artifact = self.registry.by_id.get(artifact_id)
                if artifact is None or artifact_id not in selected_artifact_ids:
                    continue
                folder = f"{artifact_id} - {artifact.name}"
                source = run_path / "Prerequisite Artifact Result" / folder
                destination = run_path / folder
                if not _is_symlink(destination) and _path_exists(destination):
                    mirror_manifest_paths.add(
                        _resolve_path(destination / MIRROR_MANIFEST)
                    )
                if is_verified_prerequisite_mirror(
                    source,
                    destination,
                    artifact_id,
                ):
                    mirrored_prerequisite_paths.add(_resolve_path(source))
        files: list[OutputFile] = []

        def append_unavailable(path: Path, detail: str, *, is_directory: bool) -> None:
            try:
                parts = path.relative_to(root).parts
            except ValueError:
                parts = ()
            artifact_parts = parts if is_directory else parts[:-1]
            artifact = next(
                (
                    self._result_directories.get(part.casefold())
                    for part in artifact_parts
                    if part.casefold() in self._result_directories
                ),
                None,
            )
            artifact_id = artifact.artifact_id if artifact is not None else None
            job = job_statuses.get(artifact_id) if artifact_id is not None else None
            prerequisite_job = (
                prerequisite_statuses.get(artifact_id)
                if artifact_id is not None
                else None
            )
            files.append(
                OutputFile(
                    path=path,
                    size=0,
                    modified_at=0,
                    display_label=f"Unavailable output — {path.name or str(path)}",
                    artifact_id=artifact_id,
                    artifact_name=artifact.name if artifact is not None else None,
                    status="unavailable",
                    acquisition_status=(
                        job["status"]
                        if job is not None
                        else prerequisite_job["status"]
                        if prerequisite_job is not None
                        else None
                    ),
                    error_text=detail,
                    is_directory=is_directory,
                )
            )

        try:
            root_metadata = _io_path(root).stat()
        except OSError as exc:
            append_unavailable(
                root,
                _path_error("inspect the recorded output directory", root, exc),
                is_directory=True,
            )
            return files
        if not stat.S_ISDIR(root_metadata.st_mode):
            append_unavailable(
                root,
                f"The recorded output path is not a directory: {root}",
                is_directory=True,
            )
            return files

        def record_walk_error(error: OSError) -> None:
            location = _logical_path(error.filename) if error.filename else root
            append_unavailable(
                location,
                _path_error("enumerate output entry", location, error),
                is_directory=True,
            )

        for current, directories, filenames in os.walk(
            os.fspath(_io_path(root)),
            followlinks=False,
            onerror=record_walk_error,
        ):
            retained_directories = []
            for name in directories:
                candidate_directory = _logical_path(Path(current) / name)
                if _is_symlink(candidate_directory):
                    continue
                resolved_directory = _resolve_path(candidate_directory)
                if resolved_directory in mirrored_prerequisite_paths:
                    continue
                retained_directories.append(name)
            directories[:] = retained_directories
            for filename in filenames:
                if _logical_path(current) == root and filename == "run.json":
                    continue
                candidate = _logical_path(Path(current) / filename)
                try:
                    if _is_symlink(candidate):
                        continue
                    path = _resolve_path(candidate, strict=True)
                    if path in mirror_manifest_paths:
                        continue
                    metadata = _io_path(path).stat()
                except OSError as exc:
                    append_unavailable(
                        candidate,
                        _path_error("inspect output entry", candidate, exc),
                        is_directory=False,
                    )
                    continue
                if not path.is_relative_to(root):
                    continue
                if stat.S_ISREG(metadata.st_mode):
                    artifact = next(
                        (
                            self._result_directories.get(part.casefold())
                            for part in path.relative_to(root).parts[:-1]
                            if part.casefold() in self._result_directories
                        ),
                        None,
                    )
                    artifact_id = artifact.artifact_id if artifact is not None else None
                    relative_label = str(path.relative_to(root))
                    searchable_values = (
                        filename,
                        relative_label,
                        artifact.artifact_id if artifact is not None else "",
                        artifact.name if artifact is not None else "",
                    )
                    if needle and not any(needle in value.casefold() for value in searchable_values):
                        continue
                    job = job_statuses.get(artifact_id) if artifact_id is not None else None
                    prerequisite_job = (
                        prerequisite_statuses.get(artifact_id)
                        if artifact_id is not None
                        else None
                    )
                    if artifact_id == "A01" and path.suffix.casefold() == ".raw":
                        display_label = f"A01 · RAM image (raw) — {path.name}"
                    elif artifact is not None:
                        report_name = _PREREQUISITE_REPORT_DISPLAY_NAMES.get(
                            (artifact.artifact_id, path.name.casefold()),
                            path.name,
                        )
                        display_label = (
                            f"{artifact.artifact_id} · {artifact.name} — {report_name}"
                        )
                    else:
                        display_label = path.name
                    created_at = getattr(metadata, "st_birthtime", None)
                    files.append(
                        OutputFile(
                            path=path,
                            size=metadata.st_size,
                            modified_at=metadata.st_mtime,
                            created_at=created_at,
                            artifact_id=artifact_id,
                            artifact_name=artifact.name if artifact is not None else None,
                            display_label=display_label,
                            status=(
                                job["status"]
                                if job is not None
                                else prerequisite_job["status"]
                                if prerequisite_job is not None
                                else None
                            ),
                            acquisition_status=(
                                job["status"]
                                if job is not None
                                else prerequisite_job["status"]
                                if prerequisite_job is not None
                                else None
                            ),
                            error_text=(
                                job["error_text"]
                                if job is not None
                                else prerequisite_job["error_text"]
                                if prerequisite_job is not None
                                else ""
                            ),
                        )
                    )
        return sorted(files, key=lambda item: (item.modified_at, str(item.path).casefold()), reverse=True)

    def preview_bounded(self, run_path: Path, path: Path) -> tuple[str, bool]:
        root = self._artifact_root(run_path)
        if _is_symlink(path):
            raise ServiceError("The selected output is a symbolic link.")
        try:
            resolved = _resolve_path(path, strict=True)
        except OSError as exc:
            raise ServiceError(f"Could not resolve the selected output {path}: {exc}") from exc
        if not resolved.is_relative_to(root):
            raise ServiceError("The selected file is outside the current run's artifact directory.")
        if not stat.S_ISREG(_io_path(resolved).stat().st_mode):
            raise ServiceError("The selected output is not a regular file.")
        if resolved.suffix.lower() not in self.PREVIEW_SUFFIXES:
            raise ServiceError(f"Preview is not supported for {resolved.suffix or 'this file type'}.")
        try:
            with _io_path(resolved).open("rb") as handle:
                payload = handle.read(self.PREVIEW_LIMIT + 1)
        except OSError as exc:
            raise ServiceError(f"Could not read the selected output: {exc}") from exc
        truncated = len(payload) > self.PREVIEW_LIMIT
        text = payload[: self.PREVIEW_LIMIT].decode("utf-8", errors="replace")
        if truncated:
            text += "\n\n[Preview truncated at 128 KiB.]"
        return text, truncated

    @staticmethod
    def resolve_output(path: Path) -> Path:
        try:
            resolved = _resolve_path(path, strict=True)
        except OSError as exc:
            raise ServiceError(f"Output path is unavailable: {path}: {exc}") from exc
        return resolved

    def resolve_recorded_output(
        self,
        run_path: Path,
        path: Path,
    ) -> tuple[Path, os.stat_result]:
        root = self._artifact_root(run_path)
        if _is_symlink(path):
            raise ServiceError("The selected output is a symbolic link.")
        try:
            resolved = _resolve_path(path, strict=True)
            metadata = _io_path(resolved).stat()
        except OSError as exc:
            raise ServiceError(f"Output path is unavailable: {path}: {exc}") from exc
        if not resolved.is_relative_to(root):
            raise ServiceError("The selected output is outside the current run's artifact directory.")
        if not (stat.S_ISREG(metadata.st_mode) or stat.S_ISDIR(metadata.st_mode)):
            raise ServiceError("The selected output is not a regular file or directory.")
        return resolved, metadata

    @staticmethod
    def _output_signature(
        path: Path,
        metadata: os.stat_result,
    ) -> tuple[str, int, int, int, int]:
        return (
            str(path),
            metadata.st_size,
            metadata.st_mtime_ns,
            metadata.st_ctime_ns,
            metadata.st_ino,
        )

    def output_signature(self, run_path: Path, path: Path) -> tuple[str, int, int, int, int]:
        resolved, metadata = self.resolve_recorded_output(run_path, path)
        return self._output_signature(resolved, metadata)

    def read_integrity_report(
        self,
        run_path: Path,
        path: Path,
    ) -> tuple[dict[str, Any], tuple[str, int, int, int, int]]:
        resolved, before = self.resolve_recorded_output(run_path, path)
        if not stat.S_ISREG(before.st_mode):
            raise ServiceError("The recorded integrity report is not a regular file.")
        try:
            payload = _io_path(resolved).read_bytes()
            after = _io_path(resolved).stat()
        except OSError as exc:
            raise ServiceError(f"Could not read the recorded integrity report {path}: {exc}") from exc
        if self._output_signature(resolved, before) != self._output_signature(
            resolved,
            after,
        ):
            raise ServiceError("The recorded integrity report changed while it was being read.")
        try:
            document = json.loads(payload.decode("utf-8-sig"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ServiceError(f"The recorded integrity report is malformed: {exc}") from exc
        if not isinstance(document, dict):
            raise ServiceError("The recorded integrity report has an unsupported structure.")
        return document, self._output_signature(resolved, after)
