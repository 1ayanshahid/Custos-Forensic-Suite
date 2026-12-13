from __future__ import annotations

import importlib.util
import platform
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from GUI.services.core import ArtifactRegistry
from GUI.services.prerequisites import PrerequisiteService


@dataclass(frozen=True)
class ReadinessFinding:
    severity: str
    title: str
    detail: str


class ReadinessService:
    def __init__(
        self,
        project_root: Path,
        registry: ArtifactRegistry,
        prerequisite_service: PrerequisiteService | None = None,
    ) -> None:
        self.project_root = project_root.resolve()
        self.registry = registry
        self.prerequisite_service = prerequisite_service or PrerequisiteService(
            registry,
            self.project_root,
        )

    def probe(self, storage_parent: Path | None = None) -> list[ReadinessFinding]:
        findings: list[ReadinessFinding] = []
        is_windows = platform.system() == "Windows"
        findings.append(
            ReadinessFinding(
                "info" if is_windows else "error",
                "Operating system",
                f"{platform.system()} {platform.release()}; this release targets Windows 10/11 x64.",
            )
        )
        compatible_python = sys.version_info[:2] == (3, 12) and struct.calcsize("P") * 8 == 64
        findings.append(
            ReadinessFinding(
                "info" if compatible_python else "error",
                "Python runtime",
                f"Python {platform.python_version()}, {struct.calcsize('P') * 8}-bit ({sys.executable}).",
            )
        )
        has_qt = importlib.util.find_spec("PySide6") is not None
        findings.append(
            ReadinessFinding(
                "info" if has_qt else "error",
                "GUI dependency",
                "PySide6 is importable." if has_qt else "PySide6 is missing; rerun the root launcher setup.",
            )
        )
        missing: list[str] = []
        for artifact in self.registry.artifacts:
            entrypoint = self.project_root / artifact.directory / artifact.entrypoint
            if not entrypoint.is_file():
                missing.append(artifact.artifact_id)
        findings.append(
            ReadinessFinding(
                "info" if not missing else "error",
                "Collector inventory",
                "All 50 registered Python entry points are present."
                if not missing
                else f"Missing collector entry points: {', '.join(missing)}.",
            )
        )
        dotnet = self.project_root / ".dotnet" / "dotnet.exe"
        findings.append(
            ReadinessFinding(
                "info" if dotnet.is_file() else "warning",
                "Project-local .NET runtime",
                "Project-local dotnet.exe is present."
                if dotnet.is_file()
                else "Project-local dotnet.exe is not present; collectors that depend on it may not run.",
            )
        )
        if storage_parent is not None:
            try:
                parent = storage_parent.resolve(strict=True)
                writable = parent.is_dir()
            except OSError:
                parent = storage_parent
                writable = False
            findings.append(
                ReadinessFinding(
                    "info" if writable else "warning",
                    "Evidence storage",
                    f"Configured parent: {parent}. A write probe is required before case creation.",
                )
            )
        blocked = [
            item.artifact_id
            for item in self.registry.artifacts
            if item.readiness_status == "blocked" and item.prerequisites
        ]
        findings.append(
            ReadinessFinding(
                "warning" if blocked else "info",
                "Prerequisite input routing",
                f"Run-local prerequisite exports must be collected and validated before these "
                f"dependent artifacts can run: {', '.join(blocked)}. See each artifact's details "
                "for its required inputs and tool requirements."
                if blocked
                else "No prerequisite input blockers are registered.",
            )
        )
        findings.append(
            ReadinessFinding(
                "warning",
                "Validation scope",
                "No collector has been executed by the readiness check; acquisition results are not certified.",
            )
        )
        return findings
