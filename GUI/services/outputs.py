from __future__ import annotations

import json
import os
import sqlite3
import stat
from dataclasses import dataclass
from pathlib import Path

from GUI.services.core import ArtifactRegistry, Database, ServiceError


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
                    f"{artifact.name}_Result",
                    f"{artifact.artifact_id} {artifact.name}_Result",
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
                    "SELECT run_id, profile, status, output_path, created_at FROM runs "
                    "WHERE case_id=? ORDER BY created_at DESC",
                    (case_id,),
                )
            )

    @staticmethod
    def _artifact_root(run_path: Path) -> Path:
        if run_path.is_symlink():
            raise ServiceError("The selected run directory is a symbolic link.")
        run_root = run_path.resolve()
        artifacts_entry = run_path / "artifacts"
        if artifacts_entry.is_symlink():
            raise ServiceError("The run's artifacts directory is a symbolic link.")
        root = artifacts_entry.resolve() if artifacts_entry.exists() else run_root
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
            metadata_path = run_path / "run.json"
            if not metadata_path.is_symlink() and metadata_path.is_file():
                try:
                    metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
                except (OSError, UnicodeDecodeError, json.JSONDecodeError):
                    metadata = {}
                if isinstance(metadata, dict):
                    prerequisite_statuses = {
                        str(item["artifact_id"]): {
                            "status": str(item.get("status", "")),
                            "error_text": str(item.get("error", "")),
                        }
                        for item in metadata.get("required_prerequisite_jobs", [])
                        if isinstance(item, dict) and item.get("artifact_id")
                    }
        files: list[OutputFile] = []

        def append_unavailable(path: Path, detail: str, *, is_directory: bool) -> None:
            files.append(
                OutputFile(
                    path=path,
                    size=0,
                    modified_at=0,
                    display_label=f"Unavailable output — {path.name or str(path)}",
                    status="unavailable",
                    error_text=detail,
                    is_directory=is_directory,
                )
            )

        try:
            root_metadata = root.stat()
        except OSError as exc:
            append_unavailable(
                root,
                f"Could not inspect the recorded output directory {root}: {exc}",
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
            location = Path(os.fsdecode(error.filename)) if error.filename else root
            append_unavailable(
                location,
                f"Could not enumerate output entry {location}: {error}",
                is_directory=True,
            )

        for current, directories, filenames in os.walk(root, followlinks=False, onerror=record_walk_error):
            directories[:] = [
                name for name in directories
                if not (Path(current) / name).is_symlink()
            ]
            for filename in filenames:
                if current == str(root) and filename == "run.json":
                    continue
                candidate = Path(current) / filename
                try:
                    if candidate.is_symlink():
                        continue
                    path = candidate.resolve(strict=True)
                    metadata = path.stat()
                except OSError as exc:
                    append_unavailable(
                        candidate,
                        f"Could not inspect output file {candidate}: {exc}",
                        is_directory=False,
                    )
                    continue
                if not path.is_relative_to(root):
                    continue
                if needle and needle not in filename.casefold():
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
                    job = job_statuses.get(artifact_id) if artifact_id is not None else None
                    prerequisite_job = (
                        prerequisite_statuses.get(artifact_id)
                        if artifact_id is not None
                        else None
                    )
                    if artifact_id == "A01" and path.suffix.casefold() == ".raw":
                        display_label = f"A01 · RAM image (raw) — {path.name}"
                    elif artifact is not None:
                        display_label = f"{artifact.artifact_id} · {artifact.name} — {path.name}"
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
        if path.is_symlink():
            raise ServiceError("The selected output is a symbolic link.")
        try:
            resolved = path.resolve(strict=True)
        except OSError as exc:
            raise ServiceError(f"Could not resolve the selected output {path}: {exc}") from exc
        if not resolved.is_relative_to(root):
            raise ServiceError("The selected file is outside the current run's artifact directory.")
        if not resolved.is_file():
            raise ServiceError("The selected output is not a regular file.")
        if resolved.suffix.lower() not in self.PREVIEW_SUFFIXES:
            raise ServiceError(f"Preview is not supported for {resolved.suffix or 'this file type'}.")
        try:
            with resolved.open("rb") as handle:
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
            resolved = path.resolve(strict=True)
        except OSError as exc:
            raise ServiceError(f"Output path is unavailable: {path}: {exc}") from exc
        return resolved
