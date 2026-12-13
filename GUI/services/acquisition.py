from __future__ import annotations

import json
import os
import sqlite3
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path
from GUI.services.core import (
    Artifact,
    ArtifactRegistry,
    AuditService,
    Database,
    ServiceError,
    StorageService,
    utc_now,
)
from GUI.services.prerequisites import PrerequisiteService


@dataclass(frozen=True)
class PlannedBlock:
    artifact_id: str
    reason: str


@dataclass(frozen=True)
class AcquisitionPlan:
    profile: str
    selected_ids: tuple[str, ...]
    scheduled_ids: tuple[str, ...]
    blocked: tuple[PlannedBlock, ...]
    warnings: tuple[str, ...]
    requires_a09_confirmation: bool
    fulfilled_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProcessInvocation:
    executable: str
    arguments: tuple[str, ...]
    working_directory: Path
    environment: dict[str, str]
    stdin_payload: str | None


class ProfileService:
    PROFILE_NAMES = ("Quick", "Standard", "Custom")

    def __init__(self, registry: ArtifactRegistry) -> None:
        self.registry = registry
        self.custom_selection: set[str] = set()

    def select(self, profile: str) -> tuple[str, ...]:
        if profile == "Quick":
            return self.registry.quick_ids
        if profile == "Standard":
            return self.registry.standard_ids
        if profile == "Custom":
            return tuple(item for item in self.registry.standard_ids if item in self.custom_selection)
        if profile == "Full":
            raise ServiceError("Full profile is disabled for this release.")
        raise ServiceError(f"Unknown acquisition profile: {profile}")

    def set_custom(self, artifact_id: str, selected: bool) -> tuple[str, ...]:
        artifact = self.registry.by_id.get(artifact_id)
        if artifact is None or not artifact.enabled:
            raise ServiceError(f"Artifact {artifact_id} is not enabled in the release catalogue.")
        if selected:
            self.custom_selection.add(artifact_id)
        else:
            self.custom_selection.discard(artifact_id)
        return self.select("Custom")

    def select_all(self) -> tuple[str, ...]:
        self.custom_selection = set(self.registry.standard_ids)
        return self.select("Custom")

    def clear_custom(self) -> tuple[str, ...]:
        self.custom_selection.clear()
        return ()


class AcquisitionService:
    def __init__(
        self,
        database: Database,
        audit: AuditService,
        registry: ArtifactRegistry,
        prerequisite_service: PrerequisiteService | None = None,
    ) -> None:
        self.database = database
        self.audit = audit
        self.registry = registry
        self.prerequisite_service = prerequisite_service or PrerequisiteService(registry)
        self.profiles = ProfileService(registry)

    def build_plan(
        self,
        profile: str,
        custom_selected: set[str] | None = None,
        *,
        confirm_a09: bool = False,
        validated_prerequisite_inputs: dict[str, dict[str, Path]] | None = None,
    ) -> AcquisitionPlan:
        if profile == "Custom":
            selected = set(self.profiles.custom_selection if custom_selected is None else custom_selected)
            unknown = selected.difference(self.registry.by_id)
            if unknown:
                raise ServiceError(f"Custom selection contains unknown IDs: {', '.join(sorted(unknown))}")
            selected_ids = tuple(item for item in self.registry.standard_ids if item in selected)
        else:
            selected_ids = self.profiles.select(profile)
            selected = set(selected_ids)

        self.prerequisite_service.assess(selected_ids)
        scheduled: list[str] = []
        blocked: list[PlannedBlock] = []
        warnings: list[str] = []
        a09_confirmation_required = False
        available_inputs = validated_prerequisite_inputs or {}
        for artifact_id in selected_ids:
            artifact = self.registry.by_id[artifact_id]
            if artifact.readiness_status == "blocked":
                if artifact.prerequisites:
                    supplied = available_inputs.get(artifact_id, {})
                    missing = tuple(
                        prerequisite_id
                        for prerequisite_id in artifact.prerequisites
                        if prerequisite_id not in supplied
                    )
                    if (
                        self.prerequisite_service.is_route_supported(artifact_id)
                        and not missing
                    ):
                        tool_issues = self.prerequisite_service.tool_issues(artifact_id)
                        if tool_issues:
                            blocked.append(
                                PlannedBlock(
                                    artifact_id,
                                    "Missing runtime/tool dependency: "
                                    + "; ".join(tool_issues),
                                )
                            )
                        else:
                            scheduled.append(artifact_id)
                    else:
                        reason = (
                            self.prerequisite_service.blocker_reason(artifact_id)
                            if self.prerequisite_service.is_route_supported(artifact_id)
                            else self.prerequisite_service.blocker_reason(artifact_id)
                        )
                        blocked.append(PlannedBlock(artifact_id, reason))
                else:
                    blocked.append(PlannedBlock(artifact_id, artifact.readiness_reason))
                continue
            else:
                scheduled.append(artifact_id)
                if artifact.readiness_status == "unverified":
                    warnings.append(
                        "The listed output contract has not been stub-tested; collectors are launched directly "
                        "from their Python entry points."
                    )
        return AcquisitionPlan(
            profile=profile,
            selected_ids=selected_ids,
            scheduled_ids=tuple(scheduled),
            blocked=tuple(blocked),
            warnings=tuple(dict.fromkeys(warnings)),
            requires_a09_confirmation=a09_confirmation_required,
        )

    def create_run(self, case_id: str, plan: AcquisitionPlan, case_path: Path) -> tuple[str, Path]:
        if not plan.scheduled_ids:
            raise ServiceError("The plan has no schedulable artifacts.")
        run_id = uuid.uuid4().hex
        run_path = StorageService.create_run_directory(case_path, run_id)
        now = utc_now()
        blocked = [{"artifact_id": item.artifact_id, "reason": item.reason} for item in plan.blocked]
        try:
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO runs
                       (run_id, case_id, profile, selected_json, scheduled_json, blocked_json,
                        status, output_path, created_at)
                       VALUES (?, ?, ?, ?, ?, ?, 'queued', ?, ?)""",
                    (
                        run_id, case_id, plan.profile, json.dumps(plan.selected_ids),
                        json.dumps(plan.scheduled_ids), json.dumps(blocked), str(run_path), now,
                    ),
                )
                for sequence, artifact_id in enumerate(plan.scheduled_ids):
                    artifact = self.registry.by_id[artifact_id]
                    connection.execute(
                        """INSERT INTO run_jobs
                           (run_id, artifact_id, artifact_name, sequence, status)
                           VALUES (?, ?, ?, ?, 'queued')""",
                        (run_id, artifact_id, artifact.name, sequence),
                    )
                self.audit.record(
                    "acquisition.queued",
                    case_id=case_id,
                    run_id=run_id,
                    details={
                        "profile": plan.profile,
                        "selected": plan.selected_ids,
                        "scheduled": plan.scheduled_ids,
                        "blocked": blocked,
                        "warnings": plan.warnings,
                    },
                    connection=connection,
                )
        except sqlite3.Error as exc:
            raise ServiceError(f"Acquisition metadata could not be saved: {exc}") from exc
        return run_id, run_path

    def mark_run_started(self, run_id: str) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE runs SET status='running', started_at=? WHERE run_id=?",
                (utc_now(), run_id),
            )
            self.audit.record("acquisition.started", run_id=run_id, severity="info", connection=connection)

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
        if status not in {"succeeded", "failed", "cancelled"}:
            raise ServiceError(f"Invalid job completion status: {status}")
        with self.database.transaction() as connection:
            connection.execute(
                """UPDATE run_jobs
                   SET status=?, completed_at=?, exit_code=?, log_text=?, error_text=?
                   WHERE run_id=? AND artifact_id=?""",
                (status, utc_now(), exit_code, log_text[-100_000:], error_text, run_id, artifact_id),
            )
            self.audit.record(
                f"artifact.{status}",
                severity="error" if status == "failed" else ("warning" if status == "cancelled" else "info"),
                run_id=run_id,
                details={"artifact_id": artifact_id, "exit_code": exit_code, "error": error_text},
                connection=connection,
            )

    def finish_run(self, run_id: str, status: str, error_summary: str = "") -> None:
        if status not in {"succeeded", "partial", "failed", "cancelled"}:
            raise ServiceError(f"Invalid run completion status: {status}")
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

    def query_runs(self, case_id: str | None = None, search: str = "") -> list[sqlite3.Row]:
        query = "SELECT * FROM runs"
        clauses: list[str] = []
        parameters: list[str] = []
        if case_id:
            clauses.append("case_id=?")
            parameters.append(case_id)
        if search.strip():
            pattern = f"%{search.strip()}%"
            clauses.append("(run_id LIKE ? OR profile LIKE ? OR status LIKE ?)")
            parameters.extend([pattern] * 3)
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY created_at DESC"
        with self.database.connect() as connection:
            return list(connection.execute(query, parameters))


class ProcessRunner:
    def __init__(self, project_root: Path, python_executable: str | None = None) -> None:
        self.project_root = project_root.resolve()
        self.python_executable = python_executable or sys.executable

    def build_invocation(
        self,
        artifact: Artifact,
        run_path: Path,
        *,
        confirm_a09: bool = False,
    ) -> ProcessInvocation:
        entrypoint = (self.project_root / artifact.directory / artifact.entrypoint).resolve()
        if not entrypoint.is_relative_to(self.project_root):
            raise ServiceError(f"Collector entry point escapes the project root: {entrypoint}")
        if not entrypoint.is_file():
            raise ServiceError(f"Collector entry point is missing: {entrypoint}")
        run_root = run_path.resolve()
        output_dir = (run_root / "artifacts" / artifact.artifact_id).resolve()
        if not output_dir.is_relative_to((run_root / "artifacts").resolve()):
            raise ServiceError("Artifact output path escapes the current run.")
        output_dir.mkdir(parents=True, exist_ok=True)
        output = artifact.output
        interface = output.get("interface")
        arguments: list[str] = [str(entrypoint)]
        environment = os.environ.copy()
        environment["CUSTOS_PROJECT_ROOT"] = str(self.project_root)
        environment["PYTHONUNBUFFERED"] = "1"
        if interface == "environment":
            environment[str(output["variable"])] = str(output_dir)
        elif interface == "flag":
            flag = str(output["flag"])
            kind = str(output["kind"])
            destination = output_dir if kind == "directory" else output_dir / f"{artifact.artifact_id}_output.json"
            arguments.extend([flag, str(destination)])
        elif interface == "flags":
            arguments.extend(
                [
                    str(output["primary_flag"]),
                    str(output_dir / f"{artifact.artifact_id}_processes.json"),
                    str(output["secondary_flag"]),
                    str(output_dir / f"{artifact.artifact_id}_threads.json"),
                ]
            )
        else:
            raise ServiceError(f"Unsupported output interface for {artifact.artifact_id}: {interface!r}")

        dotnet_root = self.project_root / ".dotnet"
        if dotnet_root.is_dir():
            environment["DOTNET_ROOT"] = str(dotnet_root)
            environment["DOTNET_ROOT_X64"] = str(dotnet_root)
            environment["DOTNET_MULTILEVEL_LOOKUP"] = "0"
            environment["PATH"] = str(dotnet_root) + os.pathsep + environment.get("PATH", "")

        stdin_payload: str | None = None
        if artifact.artifact_id == "A28":
            if not confirm_a09:
                raise ServiceError("A28 requires explicit confirmation before its A09 prompt can be answered.")
            stdin_payload = "Y\n"
        return ProcessInvocation(
            executable=self.python_executable,
            arguments=tuple(arguments),
            working_directory=self.project_root,
            environment=environment,
            stdin_payload=stdin_payload,
        )
