from __future__ import annotations

import json
import os
import sqlite3
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Generator

import yaml


class ServiceError(RuntimeError):
    """A user-actionable application service failure."""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def application_data_dir() -> Path:
    base = os.environ.get("LOCALAPPDATA")
    if not base:
        raise ServiceError("LOCALAPPDATA is not available; the application cannot choose a safe data location.")
    path = Path(base) / "CustosForensicSuite"
    path.mkdir(parents=True, exist_ok=True)
    return path


@dataclass(frozen=True)
class Artifact:
    artifact_id: str
    name: str
    directory: str
    entrypoint: str
    launcher: str
    output: dict[str, Any]
    prerequisites: tuple[str, ...]
    readiness_status: str
    readiness_reason: str
    blockers: tuple[str, ...]
    enabled: bool
    details: dict[str, str] = field(default_factory=dict)
    requires_elevation: bool = False


class ArtifactRegistry:
    def __init__(
        self,
        artifacts: list[Artifact],
        profiles: dict[str, Any],
    ) -> None:
        self.artifacts = artifacts
        self.by_id = {artifact.artifact_id: artifact for artifact in artifacts}
        self.quick_ids = tuple(profiles["quick"])
        self.standard_ids = tuple(profiles["standard"])

    @classmethod
    def load(cls, path: Path) -> ArtifactRegistry:
        try:
            data = yaml.safe_load(path.read_text(encoding="utf-8"))
        except (OSError, yaml.YAMLError) as exc:
            raise ServiceError(f"Could not load artifact registry {path}: {exc}") from exc
        if not isinstance(data, dict) or data.get("schema_version") != 1:
            raise ServiceError("Artifact registry has an unsupported schema version.")
        raw_artifacts = data.get("artifacts")
        profiles = data.get("profiles")
        if not isinstance(raw_artifacts, list) or not isinstance(profiles, dict):
            raise ServiceError("Artifact registry is missing artifacts or profiles.")
        artifacts: list[Artifact] = []
        for raw in raw_artifacts:
            try:
                details = raw.get("details", {})
                if not isinstance(details, dict) or any(
                    not isinstance(key, str) or not isinstance(value, str)
                    for key, value in details.items()
                ):
                    raise TypeError("artifact details must be a mapping of strings")
                artifacts.append(
                    Artifact(
                        artifact_id=str(raw["id"]),
                        name=str(raw["name"]),
                        directory=str(raw["directory"]),
                        entrypoint=str(raw["entrypoint"]),
                        launcher=str(raw["launcher"]),
                        output=dict(raw["output"]),
                        prerequisites=tuple(raw.get("prerequisites", ())),
                        readiness_status=str(raw["readiness_status"]),
                        readiness_reason=str(raw.get("readiness_reason", "")),
                        blockers=tuple(raw.get("blockers", ())),
                        enabled=bool(raw["enabled"]),
                        details=dict(details),
                        requires_elevation=bool(raw.get("requires_elevation", True)),
                    )
                )
            except (KeyError, TypeError, ValueError) as exc:
                raise ServiceError(f"Invalid artifact registry entry: {raw!r}") from exc
        ids = [artifact.artifact_id for artifact in artifacts]
        if len(artifacts) != 50 or len(set(ids)) != 50:
            raise ServiceError(f"Expected 50 unique enabled artifacts, found {len(set(ids))}.")
        if tuple(profiles.get("quick", ())) != (
            "A30", "A01", "A03", "A42", "A02", "A04", "A05", "A68", "A06", "A07", "A23", "A40"
        ):
            raise ServiceError("Quick profile does not match the approved 12-artifact order.")
        if tuple(profiles.get("standard", ())) != tuple(ids):
            raise ServiceError("Standard profile must match the complete registry order.")
        if profiles.get("full") != "disabled":
            raise ServiceError("Full profile must remain disabled.")
        if any(not artifact.enabled for artifact in artifacts):
            raise ServiceError("The release inventory must keep all 50 catalogue entries enabled.")
        return cls(artifacts, profiles)


class Database:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connect(self) -> Generator[sqlite3.Connection, None, None]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        try:
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def initialize(self) -> None:
        with self.connect() as connection:
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version > 1:
                raise ServiceError(f"Database schema version {version} is newer than this application.")
            connection.executescript(
                """
                CREATE TABLE IF NOT EXISTS cases (
                    case_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    reference TEXT NOT NULL,
                    examiner TEXT NOT NULL,
                    description TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL CHECK (status IN ('open', 'closed')),
                    storage_path TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    closed_at TEXT
                );
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL REFERENCES cases(case_id),
                    profile TEXT NOT NULL,
                    selected_json TEXT NOT NULL,
                    scheduled_json TEXT NOT NULL,
                    blocked_json TEXT NOT NULL,
                    status TEXT NOT NULL,
                    output_path TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    error_summary TEXT NOT NULL DEFAULT ''
                );
                CREATE TABLE IF NOT EXISTS run_jobs (
                    run_id TEXT NOT NULL REFERENCES runs(run_id),
                    artifact_id TEXT NOT NULL,
                    artifact_name TEXT NOT NULL,
                    sequence INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    exit_code INTEGER,
                    log_text TEXT NOT NULL DEFAULT '',
                    error_text TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (run_id, artifact_id)
                );
                CREATE TABLE IF NOT EXISTS preferences (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS audit_events (
                    event_id TEXT PRIMARY KEY,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    case_id TEXT,
                    run_id TEXT,
                    details_json TEXT NOT NULL
                );
                CREATE TRIGGER IF NOT EXISTS audit_events_no_update
                BEFORE UPDATE ON audit_events BEGIN
                    SELECT RAISE(ABORT, 'audit events are append-only');
                END;
                CREATE TRIGGER IF NOT EXISTS audit_events_no_delete
                BEFORE DELETE ON audit_events BEGIN
                    SELECT RAISE(ABORT, 'audit events are append-only');
                END;
                CREATE INDEX IF NOT EXISTS idx_cases_updated ON cases(updated_at DESC);
                CREATE INDEX IF NOT EXISTS idx_runs_case_created ON runs(case_id, created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp DESC);
                PRAGMA user_version = 1;
                """
            )

    @contextmanager
    def transaction(self) -> Generator[sqlite3.Connection, None, None]:
        with self.connect() as connection:
            yield connection


class StorageService:
    @staticmethod
    def default_parent() -> Path:
        return application_data_dir() / "Cases"

    @staticmethod
    def validate_parent(path: Path) -> Path:
        resolved = path.expanduser().resolve()
        if not resolved.exists() or not resolved.is_dir():
            raise ServiceError(f"Storage parent does not exist or is not a directory: {resolved}")
        probe: str | None = None
        try:
            with tempfile.NamedTemporaryFile(prefix=".custos-write-test-", dir=resolved, delete=False) as handle:
                probe = handle.name
                handle.write(b"Custos storage check")
        except OSError as exc:
            raise ServiceError(f"Storage parent is not writable: {resolved}: {exc}") from exc
        finally:
            if probe is not None:
                try:
                    Path(probe).unlink()
                except OSError as exc:
                    raise ServiceError(f"Could not remove the temporary storage check file {probe}: {exc}") from exc
        return resolved

    @staticmethod
    def create_case_directory(parent: Path, case_id: str) -> Path:
        root = StorageService.validate_parent(parent)
        case_path = (root / case_id).resolve()
        if case_path.parent != root:
            raise ServiceError("Case path escapes the configured storage parent.")
        case_path.mkdir()
        (case_path / "runs").mkdir()
        return case_path

    @staticmethod
    def create_run_directory(case_path: Path, run_id: str) -> Path:
        run_path = (case_path / "runs" / run_id).resolve()
        if run_path.parent != (case_path / "runs").resolve():
            raise ServiceError("Run path escapes the case directory.")
        run_path.mkdir(parents=True, exist_ok=False)
        (run_path / "artifacts").mkdir()
        return run_path


@dataclass(frozen=True)
class CaseRecord:
    case_id: str
    name: str
    reference: str
    examiner: str
    description: str
    status: str
    storage_path: Path
    created_at: str
    updated_at: str


class AuditService:
    def __init__(self, database: Database) -> None:
        self.database = database

    def record(
        self,
        action: str,
        *,
        severity: str = "info",
        case_id: str | None = None,
        run_id: str | None = None,
        details: dict[str, Any] | None = None,
        connection: sqlite3.Connection | None = None,
    ) -> None:
        statement = (
            "INSERT INTO audit_events "
            "(event_id, timestamp, severity, actor, action, case_id, run_id, details_json) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)"
        )
        values = (
            uuid.uuid4().hex, utc_now(), severity, os.environ.get("USERNAME", "local-user"),
            action, case_id, run_id, json.dumps(details or {}, sort_keys=True),
        )
        if connection is not None:
            connection.execute(statement, values)
            return
        with self.database.transaction() as conn:
            conn.execute(statement, values)

    def query(self, search: str = "", severity: str = "All", limit: int = 1000) -> list[sqlite3.Row]:
        clauses: list[str] = []
        parameters: list[Any] = []
        if severity != "All":
            clauses.append("severity = ?")
            parameters.append(severity.lower())
        if search.strip():
            pattern = f"%{search.strip()}%"
            clauses.append("(action LIKE ? OR details_json LIKE ? OR case_id LIKE ? OR run_id LIKE ?)")
            parameters.extend([pattern] * 4)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self.database.connect() as connection:
            return list(
                connection.execute(
                    f"SELECT * FROM audit_events {where} ORDER BY timestamp DESC LIMIT ?",
                    (*parameters, max(1, min(limit, 5000))),
                )
            )


class CaseService:
    def __init__(self, database: Database, audit: AuditService) -> None:
        self.database = database
        self.audit = audit

    @staticmethod
    def _required(value: str, label: str, maximum: int = 160) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ServiceError(f"{label} is required.")
        if len(cleaned) > maximum:
            raise ServiceError(f"{label} must be {maximum} characters or fewer.")
        return cleaned

    @staticmethod
    def _record(row: sqlite3.Row) -> CaseRecord:
        return CaseRecord(
            row["case_id"], row["name"], row["reference"], row["examiner"],
            row["description"], row["status"], Path(row["storage_path"]),
            row["created_at"], row["updated_at"],
        )

    def list_cases(self, search: str = "") -> list[CaseRecord]:
        query = "SELECT * FROM cases"
        parameters: tuple[str, ...] = ()
        if search.strip():
            pattern = f"%{search.strip()}%"
            query += " WHERE name LIKE ? OR reference LIKE ? OR examiner LIKE ?"
            parameters = (pattern, pattern, pattern)
        query += " ORDER BY updated_at DESC"
        with self.database.connect() as connection:
            rows = connection.execute(query, parameters)
            return [self._record(row) for row in rows]

    def get(self, case_id: str) -> CaseRecord:
        with self.database.connect() as connection:
            row = connection.execute("SELECT * FROM cases WHERE case_id = ?", (case_id,)).fetchone()
        if row is None:
            raise ServiceError(f"Case {case_id} was not found.")
        return self._record(row)

    def create(
        self,
        name: str,
        reference: str,
        examiner: str,
        description: str,
        storage_parent: Path,
    ) -> CaseRecord:
        name = self._required(name, "Case name")
        reference = self._required(reference, "Case reference", 80)
        examiner = self._required(examiner, "Examiner", 120)
        if len(description) > 4000:
            raise ServiceError("Description must be 4000 characters or fewer.")
        case_id = uuid.uuid4().hex
        case_path = StorageService.create_case_directory(storage_parent, case_id)
        now = utc_now()
        try:
            with self.database.transaction() as connection:
                connection.execute(
                    """INSERT INTO cases
                       (case_id, name, reference, examiner, description, status, storage_path, created_at, updated_at)
                       VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?)""",
                    (case_id, name, reference, examiner, description.strip(), str(case_path), now, now),
                )
                self.audit.record("case.created", case_id=case_id, details={"name": name}, connection=connection)
        except sqlite3.Error as exc:
            raise ServiceError(f"Case metadata could not be saved: {exc}") from exc
        return self.get(case_id)

    def edit(self, case_id: str, name: str, reference: str, examiner: str, description: str) -> CaseRecord:
        current = self.get(case_id)
        if current.status != "open":
            raise ServiceError("Closed cases cannot be edited.")
        name = self._required(name, "Case name")
        reference = self._required(reference, "Case reference", 80)
        examiner = self._required(examiner, "Examiner", 120)
        if len(description) > 4000:
            raise ServiceError("Description must be 4000 characters or fewer.")
        now = utc_now()
        with self.database.transaction() as connection:
            connection.execute(
                """UPDATE cases SET name=?, reference=?, examiner=?, description=?, updated_at=?
                   WHERE case_id=?""",
                (name, reference, examiner, description.strip(), now, case_id),
            )
            self.audit.record("case.edited", case_id=case_id, details={"name": name}, connection=connection)
        return self.get(case_id)

    def set_closed(self, case_id: str, closed: bool) -> CaseRecord:
        current = self.get(case_id)
        status = "closed" if closed else "open"
        now = utc_now()
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE cases SET status=?, closed_at=?, updated_at=? WHERE case_id=?",
                (status, now if closed else None, now, case_id),
            )
            self.audit.record(
                "case.closed" if closed else "case.reopened",
                case_id=case_id,
                details={"previous_status": current.status},
                connection=connection,
            )
        return self.get(case_id)


class PreferenceService:
    DEFAULTS: dict[str, Any] = {
        "theme": "dark",
        "preserve_prerequisites": False,
        "notifications": True,
        "reduced_motion": False,
        "resource_interval": 1,
        "storage_parent": "",
        "storage_parent_migrated": False,
    }

    def __init__(self, database: Database) -> None:
        self.database = database

    def get(self, key: str) -> Any:
        if key not in self.DEFAULTS:
            raise ServiceError(f"Unknown preference: {key}")
        with self.database.connect() as connection:
            row = connection.execute("SELECT value FROM preferences WHERE key=?", (key,)).fetchone()
        return self.DEFAULTS[key] if row is None else json.loads(row["value"])

    def all(self) -> dict[str, Any]:
        return {key: self.get(key) for key in self.DEFAULTS}

    def set(self, key: str, value: Any) -> None:
        if key not in self.DEFAULTS:
            raise ServiceError(f"Unknown preference: {key}")
        if key == "theme" and value not in {"dark", "light", "graphite"}:
            raise ServiceError("Theme must be light, dark, or graphite.")
        if key == "resource_interval" and (not isinstance(value, int) or not 1 <= value <= 60):
            raise ServiceError("Resource interval must be between 1 and 60 seconds.")
        if key in {
            "preserve_prerequisites",
            "notifications",
            "reduced_motion",
            "storage_parent_migrated",
        } and not isinstance(value, bool):
            raise ServiceError(f"{key} must be a boolean.")
        if key == "storage_parent" and not isinstance(value, str):
            raise ServiceError("Storage parent must be a path string.")
        with self.database.transaction() as connection:
            connection.execute(
                """INSERT INTO preferences(key, value, updated_at) VALUES (?, ?, ?)
                   ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at""",
                (key, json.dumps(value), utc_now()),
            )
