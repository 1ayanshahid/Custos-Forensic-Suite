from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any, MutableMapping

from GUI.services.core import CaseRecord, CaseService, Database, ServiceError
from GUI.services.outputs import OutputDiscoveryService


@dataclass(frozen=True)
class CaseJobDetail:
    artifact_id: str
    artifact_name: str
    status: str
    destination: str | None
    output_files: tuple[str, ...]
    error: str
    discovered_output_files: tuple[str, ...] = ()
    output_discovery_error: str = ""


@dataclass(frozen=True)
class BlockedArtifactDetail:
    artifact_id: str
    reason: str


@dataclass(frozen=True)
class CaseRunDetail:
    run_id: str
    profile: str
    status: str
    output_path: Path
    output_available: bool
    created_at: str
    started_at: str | None
    completed_at: str | None
    error_summary: str
    selected_artifacts: tuple[tuple[str, str], ...]
    jobs: tuple[CaseJobDetail, ...]
    prerequisites: tuple[dict[str, Any], ...] | None
    blocked_artifacts: tuple[BlockedArtifactDetail, ...]
    recorded_actors: tuple[str, ...]
    counts: tuple[tuple[str, int], ...]
    manifest_error: str
    data_warnings: tuple[str, ...]


@dataclass(frozen=True)
class CaseDetailsSnapshot:
    case: CaseRecord
    closed_at: str | None
    output_available: bool
    recorded_actors: tuple[str, ...]
    runs: tuple[CaseRunDetail, ...]


def _decode_list(raw: str, label: str, warnings: list[str]) -> list[Any]:
    try:
        value = json.loads(raw)
    except (TypeError, json.JSONDecodeError):
        warnings.append(f"{label}: stored metadata is malformed.")
        return []
    if not isinstance(value, list):
        warnings.append(f"{label}: stored metadata is not a list.")
        return []
    return value


def _read_manifest(
    run_path: Path,
    case_id: str,
    run_id: str,
) -> tuple[dict[str, Any] | None, str]:
    manifest_path = run_path / "run.json"
    if run_path.is_symlink() or manifest_path.is_symlink():
        return None, f"Run metadata cannot be read through a symbolic link: {manifest_path}"
    if not manifest_path.is_file():
        return None, f"Run manifest is not recorded at {manifest_path}."
    try:
        if manifest_path.stat().st_size > 1_000_000:
            return None, f"Run manifest exceeds the 1 MiB inspection limit: {manifest_path}"
        value = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"Could not read run manifest at {manifest_path}: {exc}"
    if not isinstance(value, dict):
        return None, f"Run manifest is malformed: {manifest_path}"
    if value.get("run_id") != run_id or value.get("case_id") != case_id:
        return None, f"Run manifest identity does not match run {run_id} and case {case_id}."
    return value, ""


def _manifest_jobs(manifest: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    if manifest is None:
        return {}
    jobs = manifest.get("scheduled_jobs")
    if not isinstance(jobs, list):
        return {}
    return {
        str(item["artifact_id"]): item
        for item in jobs
        if isinstance(item, dict) and isinstance(item.get("artifact_id"), str)
    }


def _selected_artifacts(
    raw: str,
    manifest: dict[str, Any] | None,
    warnings: list[str],
) -> tuple[tuple[str, str], ...]:
    stored = _decode_list(raw, "Selected artifacts", warnings)
    manifest_items = manifest.get("selected_artifacts") if manifest is not None else None
    source = manifest_items if isinstance(manifest_items, list) else stored
    result: list[tuple[str, str]] = []
    for item in source:
        if isinstance(item, str):
            artifact_id, name = item, item
        elif isinstance(item, dict):
            artifact_id = item.get("artifact_id")
            name = item.get("artifact_name") or artifact_id
        else:
            continue
        if isinstance(artifact_id, str) and isinstance(name, str):
            result.append((artifact_id, name))
    return tuple(result)


def _blocked_artifacts(raw: str, warnings: list[str]) -> tuple[BlockedArtifactDetail, ...]:
    stored = _decode_list(raw, "Blocked artifacts", warnings)
    return tuple(
        BlockedArtifactDetail(item["artifact_id"], item.get("reason", ""))
        for item in stored
        if isinstance(item, dict) and isinstance(item.get("artifact_id"), str)
    )


def _job_output_files(
    manifest_job: dict[str, Any],
    artifact_id: str,
    warnings: list[str],
) -> tuple[str, ...]:
    value = manifest_job.get("output_files")
    if value is None:
        return ()
    if not isinstance(value, list):
        warnings.append(f"Artifact {artifact_id}: manifest output files are malformed.")
        return ()
    return tuple(str(path) for path in value if isinstance(path, str))


def _job_counts(rows: list[sqlite3.Row], run_status: str) -> tuple[tuple[str, int], ...]:
    statuses = [str(row["status"]) for row in rows]
    failed_states = {
        "failed",
        "preflight_blocked",
        "failed_to_start",
        "output_validation_failed",
    }
    return (
        ("selected", 0),
        ("collected", sum(status in {"succeeded", "partial"} for status in statuses)),
        ("successful", statuses.count("succeeded")),
        ("partial", statuses.count("partial")),
        ("failed", sum(status in failed_states for status in statuses)),
        (
            "skipped",
            statuses.count("skipped")
            + (statuses.count("queued") if run_status == "cancelled" else 0),
        ),
        ("cancelled", statuses.count("cancelled")),
    )


def load_case_details(
    database: Database,
    case_service: CaseService,
    case_id: str,
    *,
    output_discovery: OutputDiscoveryService | None = None,
    output_cache: MutableMapping[
        tuple[str, str, str],
        tuple[dict[str, tuple[str, ...]], dict[str, str], str],
    ] | None = None,
) -> CaseDetailsSnapshot:
    case = case_service.get(case_id)
    with database.connect() as connection:
        case_row = connection.execute(
            "SELECT closed_at FROM cases WHERE case_id=?",
            (case_id,),
        ).fetchone()
        run_rows = connection.execute(
            "SELECT run_id, profile, selected_json, blocked_json, status, output_path, "
            "created_at, started_at, completed_at, error_summary "
            "FROM runs WHERE case_id=? ORDER BY created_at DESC, run_id",
            (case_id,),
        ).fetchall()
        case_actors = connection.execute(
            "SELECT DISTINCT actor FROM audit_events WHERE case_id=? ORDER BY actor",
            (case_id,),
        ).fetchall()

        runs: list[CaseRunDetail] = []
        for row in run_rows:
            run_id = str(row["run_id"])
            output_path = Path(str(row["output_path"]))
            manifest, manifest_error = _read_manifest(output_path, case_id, run_id)
            warnings: list[str] = []
            job_rows = connection.execute(
                "SELECT artifact_id, artifact_name, status, error_text "
                "FROM run_jobs WHERE run_id=? ORDER BY sequence",
                (run_id,),
            ).fetchall()
            discovered_by_artifact: dict[str, tuple[str, ...]] = {}
            discovery_errors: dict[str, str] = {}
            run_discovery_error = ""
            if output_discovery is not None:
                cache_key = (case_id, run_id, str(output_path))
                cached_outputs = output_cache.get(cache_key) if output_cache is not None else None
                if cached_outputs is None:
                    discovered: dict[str, list[str]] = {}
                    scan_errors: dict[str, str] = {}
                    try:
                        for output in output_discovery.list_files(
                            output_path,
                            run_id=run_id,
                        ):
                            if output.is_directory:
                                if output.status == "unavailable" and output.error_text:
                                    if output.artifact_id:
                                        scan_errors[output.artifact_id] = output.error_text
                                    else:
                                        run_discovery_error = output.error_text
                                continue
                            if output.artifact_id is None:
                                continue
                            if output.status == "unavailable":
                                scan_errors[output.artifact_id] = (
                                    output.error_text or "A recorded output is unavailable."
                                )
                                continue
                            discovered.setdefault(output.artifact_id, []).append(
                                str(output.path)
                            )
                    except (OSError, sqlite3.Error, ServiceError) as exc:
                        run_discovery_error = (
                            f"Could not discover outputs for run {run_id}: {exc}"
                        )
                    discovered_by_artifact = {
                        artifact_id: tuple(paths)
                        for artifact_id, paths in discovered.items()
                    }
                    discovery_errors = scan_errors
                    if output_cache is not None:
                        output_cache[cache_key] = (
                            discovered_by_artifact,
                            discovery_errors,
                            run_discovery_error,
                        )
                else:
                    (
                        discovered_by_artifact,
                        discovery_errors,
                        run_discovery_error,
                    ) = cached_outputs
            manifest_jobs = _manifest_jobs(manifest)
            jobs_list: list[CaseJobDetail] = []
            for job in job_rows:
                artifact_id = str(job["artifact_id"])
                manifest_job = manifest_jobs.get(artifact_id, {})
                destination = manifest_job.get("destination")
                jobs_list.append(CaseJobDetail(
                    artifact_id=str(job["artifact_id"]),
                    artifact_name=str(job["artifact_name"]),
                    status=str(job["status"]),
                    destination=str(destination) if isinstance(destination, str) else None,
                    output_files=_job_output_files(manifest_job, artifact_id, warnings),
                    error=str(job["error_text"] or ""),
                    discovered_output_files=discovered_by_artifact.get(
                        artifact_id,
                        (),
                    ),
                    output_discovery_error=(
                        discovery_errors.get(artifact_id, "")
                        or run_discovery_error
                    ),
                ))
            jobs = tuple(jobs_list)
            blocked = _blocked_artifacts(str(row["blocked_json"] or "[]"), warnings)
            prerequisites_value = (
                manifest.get("required_prerequisite_jobs")
                if manifest is not None
                else None
            )
            prerequisites = (
                tuple(item for item in prerequisites_value if isinstance(item, dict))
                if isinstance(prerequisites_value, list)
                else None
            )
            actor_rows = connection.execute(
                "SELECT DISTINCT actor FROM audit_events WHERE run_id=? ORDER BY actor",
                (run_id,),
            ).fetchall()
            counts = dict(_job_counts(list(job_rows), str(row["status"])))
            counts["selected"] = len(
                _selected_artifacts(str(row["selected_json"] or "[]"), manifest, warnings)
            )
            runs.append(
                CaseRunDetail(
                    run_id=run_id,
                    profile=str(row["profile"]),
                    status=str(row["status"]),
                    output_path=output_path,
                    output_available=output_path.is_dir() and not output_path.is_symlink(),
                    created_at=str(row["created_at"]),
                    started_at=str(row["started_at"]) if row["started_at"] else None,
                    completed_at=str(row["completed_at"]) if row["completed_at"] else None,
                    error_summary=str(row["error_summary"] or ""),
                    selected_artifacts=_selected_artifacts(
                        str(row["selected_json"] or "[]"),
                        manifest,
                        warnings,
                    ),
                    jobs=jobs,
                    prerequisites=prerequisites,
                    blocked_artifacts=blocked,
                    recorded_actors=tuple(str(actor["actor"]) for actor in actor_rows),
                    counts=tuple(counts.items()),
                    manifest_error=manifest_error,
                    data_warnings=tuple(dict.fromkeys(warnings)),
                )
            )

    return CaseDetailsSnapshot(
        case=case,
        closed_at=str(case_row["closed_at"]) if case_row and case_row["closed_at"] else None,
        output_available=case.storage_path.is_dir() and not case.storage_path.is_symlink(),
        recorded_actors=tuple(str(actor["actor"]) for actor in case_actors),
        runs=tuple(runs),
    )
