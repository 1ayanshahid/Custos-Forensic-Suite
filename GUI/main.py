from __future__ import annotations

import argparse
import os
import sqlite3
import sys
from pathlib import Path

from PySide6.QtCore import QLockFile
from PySide6.QtWidgets import QApplication, QMessageBox

from GUI.services.acquisition import AcquisitionService
from GUI.services.core import (
    ArtifactRegistry,
    AuditService,
    CaseService,
    Database,
    PreferenceService,
    ServiceError,
    StorageService,
    application_data_dir,
)
from GUI.services.elevated_collector import ElevationError, decode_request, is_windows_administrator
from GUI.services.outputs import OutputDiscoveryService
from GUI.services.prerequisites import PrerequisiteService
from GUI.services.readiness import ReadinessService
from GUI.ui.main_window import MainWindow


SOURCE_CONTEXT_KEYS = {
    "APPDATA",
    "LOCALAPPDATA",
    "USERPROFILE",
    "USERNAME",
    "HOMEDRIVE",
    "HOMEPATH",
}


def _startup_arguments(argv: list[str]) -> list[str]:
    parser = argparse.ArgumentParser(add_help=False, allow_abbrev=False)
    parser.add_argument("--custos-launch-context")
    parsed, application_arguments = parser.parse_known_args(argv)
    if parsed.custos_launch_context:
        try:
            context = decode_request(parsed.custos_launch_context)
        except ElevationError as exc:
            raise ServiceError(f"The launcher context is invalid: {exc}") from exc
        if not all(
            key in SOURCE_CONTEXT_KEYS and isinstance(value, str) and value
            for key, value in context.items()
        ):
            raise ServiceError("The launcher supplied an unsupported or empty source-profile value.")
        os.environ.update(context)
        if context.get("USERPROFILE"):
            os.environ["CUSTOS_SOURCE_PROFILE"] = context["USERPROFILE"]
    return application_arguments


def main(argv: list[str] | None = None) -> int:
    try:
        application_arguments = _startup_arguments(
            list(sys.argv[1:] if argv is None else argv)
        )
    except ServiceError as exc:
        app = QApplication([sys.argv[0]])
        QMessageBox.critical(None, "Custos startup failed", str(exc))
        return 1

    app = QApplication([sys.argv[0], *application_arguments])
    app.setApplicationName("Custos Forensic Suite")
    app.setOrganizationName("Custos")
    if os.name == "nt":
        try:
            elevated = is_windows_administrator()
        except ElevationError as exc:
            QMessageBox.critical(
                None,
                "Administrator access required",
                f"Could not determine administrator access. The GUI was not started.\n\n{exc}",
            )
            return 1
        if not elevated:
            QMessageBox.critical(
                None,
                "Administrator access required",
                "Custos Forensic Suite must be started with administrator access. "
                "Close this window and use the repository's launch.bat. "
                "The GUI and collectors were not started.",
            )
            return 1

    project_root = Path(__file__).resolve().parents[1]
    instance_lock: QLockFile | None = None
    try:
        data_dir = application_data_dir()
        instance_lock = QLockFile(str(data_dir / "gui-instance.lock"))
        if not instance_lock.tryLock(0):
            QMessageBox.warning(
                None,
                "Custos already running",
                "Another Custos Forensic Suite GUI instance is already running, "
                "or its instance lock cannot be accessed. No second window was opened.",
            )
            return 1
        registry = ArtifactRegistry.load(
            project_root / "GUI" / "integrations" / "registry" / "artifacts.yaml"
        )
        database = Database(data_dir / "custos-metadata.sqlite3")
        audit = AuditService(database)
        cases = CaseService(database, audit)
        preferences = PreferenceService(database)
        storage_parent_value = preferences.get("storage_parent")
        storage_parent_migrated = preferences.get("storage_parent_migrated")
        legacy_default = StorageService.default_parent()
        if not storage_parent_value:
            storage_parent = project_root
            preferences.set("storage_parent", str(storage_parent))
        elif (
            not storage_parent_migrated
            and Path(storage_parent_value).resolve() == legacy_default.resolve()
        ):
            storage_parent = project_root
            preferences.set("storage_parent", str(storage_parent))
        else:
            storage_parent = Path(storage_parent_value)
        storage_parent.mkdir(parents=True, exist_ok=True)
        storage_parent = StorageService.validate_parent(storage_parent)
        if not storage_parent_migrated:
            preferences.set("storage_parent_migrated", True)
        prerequisites = PrerequisiteService(registry, project_root)
        acquisition = AcquisitionService(database, audit, registry, prerequisites)
        outputs = OutputDiscoveryService(database, registry)
        readiness = ReadinessService(project_root, registry, prerequisites)
        audit.record("application.started", details={"registry_entries": len(registry.artifacts)})
        window = MainWindow(
            project_root,
            database,
            registry,
            cases,
            audit,
            preferences,
            acquisition,
            outputs,
            readiness,
        )
        window.show()
        return app.exec()
    except (ServiceError, OSError, sqlite3.Error) as exc:
        QMessageBox.critical(None, "Custos startup failed", str(exc))
        return 1
    finally:
        if instance_lock is not None and instance_lock.isLocked():
            instance_lock.unlock()


if __name__ == "__main__":
    raise SystemExit(main())
