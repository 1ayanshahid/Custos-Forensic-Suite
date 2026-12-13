from __future__ import annotations

import importlib.util
import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from GUI.services.core import ArtifactRegistry, ServiceError


@dataclass(frozen=True)
class DependencyLink:
    dependent_id: str
    prerequisite_id: str


@dataclass(frozen=True)
class PrerequisiteAssessment:
    selected_ids: tuple[str, ...]
    required_ids: tuple[str, ...]
    links: tuple[DependencyLink, ...]

    @property
    def dependent_ids(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(link.dependent_id for link in self.links))


class PrerequisiteService:
    REGISTRY_CONSUMERS = frozenset(
        {"A10", "A12", "A32", "A33", "A34", "A35", "A43", "A49", "A55", "A56", "A73"}
    )
    A08_HIVES_BY_DEPENDENT = {
        "A10": ("SYSTEM",),
        "A12": ("SYSTEM",),
        "A32": (),
        "A33": (),
        "A34": (),
        "A35": (),
        "A43": (),
        "A49": ("SYSTEM",),
        "A55": ("SYSTEM", "SOFTWARE"),
        "A56": ("SYSTEM",),
        "A73": ("SYSTEM",),
    }
    A08_NTUSER_DEPENDENTS = frozenset(
        {"A32", "A33", "A34", "A35", "A43", "A55"}
    )
    A08_USRCLASS_DEPENDENTS = frozenset({"A33"})
    SUPPORTED_INPUT_ROUTES = frozenset(
        {*A08_HIVES_BY_DEPENDENT, "A28"}
    )
    TOOL_FILES = {
        "A12": (
            ("_tools/AppCompatCacheParser/AppCompatCacheParser.exe", "AppCompatCacheParser"),
        ),
        "A32": (
            ("_tools/RECmd/RECmd/RECmd.exe", "RECmd.exe"),
            ("_tools/RECmd/RECmd/BatchExamples/UserActivity.reb", "RECmd UserActivity batch"),
        ),
        "A33": (("_tools/SBECmd/SBECmd.exe", "SBECmd.exe"),),
        "A34": (
            ("_tools/RECmd/RECmd/RECmd.exe", "RECmd.exe"),
            ("_tools/RECmd/RECmd/BatchExamples/UserActivity.reb", "RECmd UserActivity batch"),
        ),
        "A35": (
            ("_tools/RECmd/RECmd/RECmd.exe", "RECmd.exe"),
            ("_tools/RECmd/RECmd/BatchExamples/UserActivity.reb", "RECmd UserActivity batch"),
        ),
    }
    COLLECTOR_DETAILS = {
        "A10": (
            "A10 receives the validated A08 SYSTEM hive, its run-local export directory, and "
            "source/profile context through explicit input arguments. The GUI validates the "
            "manifest, saved path, readability, size, SHA-256, regf signature, and Registry "
            "parser before routing the export."
        ),
        "A12": (
            "A12 receives the validated A08 SYSTEM hive, its run-local export directory, and "
            "source/profile context through explicit input arguments. The GUI validates the "
            "manifest, saved path, readability, size, SHA-256, regf signature, and Registry "
            "parser before routing the export; AppCompatCacheParser is checked separately."
        ),
        "A28": (
            "A28 receives the validated A09 Security.evtx and System.evtx files, their run-local "
            "export directory, and source context through explicit input arguments. The GUI "
            "validates the manifest, saved paths, sizes, hashes, EVTX signatures, and wevtutil "
            "readability. A28 does not consume A08."
        ),
        "A32": (
            "A32 receives validated A08 NTUSER exports and recorded profile context through "
            "explicit input arguments. The GUI validates each selected hive and profile mapping "
            "before routing it; RECmd.exe and its UserActivity batch are checked separately."
        ),
        "A33": (
            "A33 receives validated A08 NTUSER and available UsrClass exports with recorded "
            "profile context through explicit input arguments. The GUI validates each hive and "
            "profile mapping; the collector's existing behavior permits NTUSER inputs when no "
            "UsrClass export is available. SBECmd.exe is checked separately."
        ),
        "A34": (
            "A34 receives validated A08 NTUSER exports and recorded profile context through "
            "explicit input arguments. The GUI validates the hives and profile mappings before "
            "routing them; RECmd.exe and its UserActivity batch are checked separately."
        ),
        "A35": (
            "A35 receives validated A08 NTUSER exports and recorded profile context through "
            "explicit input arguments. The GUI validates the hives and profile mappings before "
            "routing them; RECmd.exe and its UserActivity batch are checked separately."
        ),
        "A43": (
            "A43 receives validated A08 NTUSER exports and recorded profile context through "
            "explicit input arguments. Profile names, SIDs, and paths are captured with the "
            "prerequisite collection and checked before routing the hives."
        ),
        "A49": (
            "A49 receives the validated A08 SYSTEM hive, its run-local export directory, and "
            "source/profile context through explicit input arguments. The GUI verifies the "
            "manifest and hive before routing the export."
        ),
        "A55": (
            "A55 receives the A08 SYSTEM and SOFTWARE machine hives plus validated NTUSER user "
            "hives and profile context through explicit input arguments. The GUI validates each "
            "hive and profile mapping before routing the exports."
        ),
        "A56": (
            "A56 receives the validated A08 SYSTEM hive, its run-local export directory, and "
            "source/profile context through explicit input arguments. The GUI verifies the "
            "manifest and hive before routing the export."
        ),
        "A73": (
            "A73 receives the validated A08 SYSTEM hive, its run-local export directory, and "
            "source/profile context through explicit input arguments. The GUI verifies the "
            "manifest and hive before routing the export."
        ),
    }
    DEPENDENCY_REASONS = {
        ("A10", "A08"): "A10 reads the A08 SYSTEM registry hive for USB storage history.",
        ("A12", "A08"): "A12 parses the A08 SYSTEM hive for Shimcache/AppCompatCache data.",
        ("A28", "A09"): "A28 queries the saved A09 Security and System event-log exports.",
        ("A32", "A08"): "A32 parses A08 NTUSER hives for per-profile UserAssist data.",
        ("A33", "A08"): "A33 parses A08 NTUSER and UsrClass hives for ShellBags.",
        ("A34", "A08"): "A34 parses A08 NTUSER hives for RecentDocs data.",
        ("A35", "A08"): "A35 parses A08 NTUSER hives for Open/Save dialog history.",
        ("A43", "A08"): "A43 parses A08 NTUSER hives for RDP client history.",
        ("A49", "A08"): "A49 reads the A08 SYSTEM hive for mounted USB volumes.",
        ("A55", "A08"): "A55 reads A08 SYSTEM, SOFTWARE, and user hives for autorun locations.",
        ("A56", "A08"): "A56 reads the A08 SYSTEM hive for service configuration.",
        ("A73", "A08"): "A73 reads the A08 SYSTEM hive for BAM/DAM activity data.",
    }

    def __init__(
        self,
        registry: ArtifactRegistry,
        project_root: Path | None = None,
    ) -> None:
        self.registry = registry
        self.project_root = project_root.resolve() if project_root is not None else None
        self._tool_issue_cache: dict[str, tuple[str, ...]] = {}

    def set_project_root(self, project_root: Path) -> None:
        resolved = project_root.resolve()
        if resolved != self.project_root:
            self.project_root = resolved
            self._tool_issue_cache.clear()

    def assess(self, selected_ids: Iterable[str]) -> PrerequisiteAssessment:
        selected = tuple(dict.fromkeys(selected_ids))
        unknown = set(selected).difference(self.registry.by_id)
        if unknown:
            raise ServiceError(f"Unknown artifact IDs in prerequisite plan: {', '.join(sorted(unknown))}")

        selected_set = set(selected)
        visited: set[str] = set()
        visiting: list[str] = []
        required: list[str] = []
        links: list[DependencyLink] = []
        link_keys: set[tuple[str, str]] = set()

        def visit(artifact_id: str) -> None:
            if artifact_id in visiting:
                cycle_start = visiting.index(artifact_id)
                cycle = visiting[cycle_start:] + [artifact_id]
                raise ServiceError(f"Prerequisite dependency cycle: {' -> '.join(cycle)}")
            if artifact_id in visited:
                return
            artifact = self.registry.by_id.get(artifact_id)
            if artifact is None:
                raise ServiceError(f"Artifact {artifact_id} declares an unknown prerequisite.")
            visiting.append(artifact_id)
            for prerequisite_id in artifact.prerequisites:
                if prerequisite_id not in self.registry.by_id:
                    raise ServiceError(
                        f"{artifact_id} declares unknown prerequisite {prerequisite_id}."
                    )
                key = (artifact_id, prerequisite_id)
                if key not in link_keys:
                    links.append(DependencyLink(*key))
                    link_keys.add(key)
                visit(prerequisite_id)
                if prerequisite_id not in selected_set and prerequisite_id not in required:
                    required.append(prerequisite_id)
            visiting.pop()
            visited.add(artifact_id)

        for artifact_id in selected:
            visit(artifact_id)
        return PrerequisiteAssessment(selected, tuple(required), tuple(links))

    def is_route_supported(self, artifact_id: str) -> bool:
        artifact = self.registry.by_id.get(artifact_id)
        return artifact is not None and (
            not artifact.prerequisites
            or artifact_id in self.SUPPORTED_INPUT_ROUTES
        )

    def blocker_reason(self, artifact_id: str) -> str:
        artifact = self.registry.by_id.get(artifact_id)
        if artifact is None:
            raise ServiceError(f"Unknown artifact ID: {artifact_id}")
        if self.is_route_supported(artifact_id):
            prerequisites = ", ".join(artifact.prerequisites)
            message = (
                f"Required prerequisite {prerequisites} has not been collected and validated "
                f"for this acquisition run."
            )
        else:
            dependencies = ", ".join(artifact.prerequisites) or "a prerequisite"
            message = (
                f"Integration unavailable: {artifact_id} requires {dependencies}, but no "
                "supported run-local input route is configured."
            )
        tool_issues = self.tool_issues(artifact_id)
        if tool_issues:
            message += " Missing runtime/tool dependency: " + "; ".join(tool_issues)
        return message

    def input_requirements(self, artifact_id: str) -> dict[str, object]:
        if artifact_id == "A28":
            return {"A09": ("Security.evtx", "System.evtx")}
        requirements: dict[str, object] = {}
        if artifact_id in self.A08_HIVES_BY_DEPENDENT:
            requirements["A08"] = {
                "required_hives": self.A08_HIVES_BY_DEPENDENT[artifact_id],
                "include_ntuser": artifact_id in self.A08_NTUSER_DEPENDENTS,
                "include_usrclass": artifact_id in self.A08_USRCLASS_DEPENDENTS,
            }
        return requirements

    def presentation(self, artifact_id: str) -> tuple[str, str, str]:
        artifact = self.registry.by_id.get(artifact_id)
        if artifact is None:
            raise ServiceError(f"Unknown artifact ID: {artifact_id}")
        if artifact.readiness_status == "blocked" and artifact.prerequisites:
            label = (
                "Prerequisite required"
                if self.is_route_supported(artifact_id)
                else "Integration unavailable"
            )
            return label, "warning", self.blocker_reason(artifact_id)
        if artifact.readiness_status == "ready":
            return "Ready", "ready", artifact.readiness_reason
        if artifact.readiness_status == "unavailable":
            return "Unavailable", "error", artifact.readiness_reason
        if artifact.readiness_status == "failed":
            return "Failed check", "error", artifact.readiness_reason
        return "Not checked", "neutral", artifact.readiness_reason

    def dependency_reason(self, dependent_id: str, prerequisite_id: str) -> str:
        return self.DEPENDENCY_REASONS.get(
            (dependent_id, prerequisite_id),
            f"The registry declares {prerequisite_id} as a prerequisite of {dependent_id}.",
        )

    def tool_issues(self, artifact_id: str) -> tuple[str, ...]:
        cached = self._tool_issue_cache.get(artifact_id)
        if cached is not None:
            return cached
        issues: list[str] = []
        if artifact_id in self.REGISTRY_CONSUMERS:
            try:
                registry_available = importlib.util.find_spec("Registry") is not None
            except (ImportError, ValueError):
                registry_available = False
            if not registry_available:
                issues.append("Python module Registry is not importable in the GUI environment")
        for relative_path, label in self.TOOL_FILES.get(artifact_id, ()):
            if self.project_root is not None and not (self.project_root / relative_path).is_file():
                issues.append(f"{label} is missing at {self._display_path(relative_path)}")
        if artifact_id == "A08" and shutil.which("reg.exe") is None and shutil.which("reg") is None:
            issues.append("Windows reg.exe is not available on PATH")
        if artifact_id in {"A09", "A28"} and shutil.which("wevtutil.exe") is None and shutil.which("wevtutil") is None:
            issues.append("Windows wevtutil is not available on PATH")
        result = tuple(issues)
        self._tool_issue_cache[artifact_id] = result
        return result

    @staticmethod
    def _display_path(path: str) -> str:
        return path.replace("/", "\\")
