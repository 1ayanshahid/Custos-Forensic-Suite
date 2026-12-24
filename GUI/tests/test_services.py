from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from GUI.services.acquisition import AcquisitionPlan, AcquisitionService, ProcessRunner
from GUI.services.core import (
    Artifact,
    ArtifactRegistry,
    AuditService,
    CaseService,
    Database,
    PreferenceService,
    ServiceError,
)
from GUI.services.gui_acquisition import (
    ArtifactDestination,
    GuiCollectorAdapter,
    GuiRunStore,
    artifact_result_folder_name,
    build_run_layout,
    finalize_new_case_layout,
)
from GUI.services.json_v2 import build_output_filename
from GUI.services.case_details import load_case_details
from GUI.services.outputs import OutputDiscoveryService
from GUI.services.prerequisites import PrerequisiteService
from GUI.services.prerequisite_inputs import (
    PrerequisiteInputError,
    explicit_a08_inputs_from_argv,
    explicit_a09_inputs_from_argv,
    validate_a08_exports,
    validate_a09_exports,
)
from GUI.services.elevated_collector import (
    _run_collector,
    cleanup_control_directory,
    create_control_directory,
    decode_request,
    request_cancellation,
)


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = PROJECT_ROOT / "GUI" / "integrations" / "registry" / "artifacts.yaml"
EXPECTED_QUICK = (
    "A30", "A01", "A03", "A42", "A02", "A04", "A05", "A68", "A06", "A07", "A23", "A40"
)
EXPECTED_BLOCKED = {
    "A10", "A12", "A28", "A32", "A33", "A34", "A35", "A43", "A49", "A55", "A56", "A73"
}


class ServiceTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        self.temporary_path = Path(self.temporary_directory.name)
        self.registry = ArtifactRegistry.load(REGISTRY_PATH)
        self.database = Database(self.temporary_path / "metadata.sqlite3")
        self.audit = AuditService(self.database)
        self.acquisition = AcquisitionService(self.database, self.audit, self.registry)


class EmbeddedReportWriterTests(unittest.TestCase):
    def test_large_v2_report_summary_uses_bounded_metadata_read(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            path = Path(temporary_directory) / "large-artifact-report.json"
            path.write_text(
                json.dumps(
                    {
                        "document_type": "artifact_data",
                        "metadata": {
                            "artifact_id": "A02",
                            "artifact_name": "Running Processes",
                        },
                        "collection": {
                            "status": None,
                            "original_status": "error",
                        },
                        "data": {
                            "records": [
                                {"padding": "x" * 2048}
                                for _ in range(600)
                            ]
                        },
                        "diagnostics": {
                            "errors": [],
                            "warnings": [],
                            "limitations": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            summary = GuiCollectorAdapter._read_json_summary(path)

        self.assertIsNotNone(summary)
        self.assertEqual(summary["artifact_id"], "A02")
        self.assertEqual(summary["collection_status"], "error")

    def test_long_prerequisite_paths_write_integrity_reports(self) -> None:
        collectors = (
            PROJECT_ROOT / "Artifacts Collectors" / "A08 - Registry Hives" / "collector.py",
            PROJECT_ROOT / "Artifacts Collectors" / "A09 - Windows Event Logs" / "collector.py",
        )
        for collector_path in collectors:
            tree = ast.parse(collector_path.read_text(encoding="utf-8"))
            report_writer_sources = [
                node.args[0].value
                for node in ast.walk(tree)
                if isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "exec"
                and node.args
                and isinstance(node.args[0], ast.Constant)
                and isinstance(node.args[0].value, str)
                and "def run_reported(" in node.args[0].value
            ]
            self.assertEqual(len(report_writer_sources), 1, collector_path)

            with tempfile.TemporaryDirectory() as temporary_directory:
                parent = Path(temporary_directory) / collector_path.parent.name
                display_name = collector_path.parent.name.split(" - ", 1)[1]
                artifact_id = collector_path.parent.name.split(" - ", 1)[0]
                report_name = build_output_filename(
                    artifact_id,
                    display_name,
                    "integrity",
                )
                staging_name = f".{report_name}.{os.getpid()}.tmp"
                component_length = 261 - len(str(parent)) - 2 - len(staging_name)
                root = parent / ("r" * component_length)
                root.mkdir(parents=True)
                report_path = root / build_output_filename(
                    artifact_id,
                    display_name,
                    "integrity",
                )
                old_staging_path = root / f".{report_path.name}.{os.getpid()}.tmp"
                self.assertLess(len(str(report_path)), 260)
                self.assertGreater(len(str(old_staging_path)), 260)

                namespace = {
                    "__file__": str(collector_path),
                    "DST": str(root),
                    "_unused_output": lambda path: path,
                }
                exec(report_writer_sources[0], namespace)

                def write_fixture_output() -> int:
                    (root / "fixture-output.json").write_text(
                        '{"fixture": true}\n',
                        encoding="utf-8",
                    )
                    return 0

                self.assertEqual(namespace["run_reported"](write_fixture_output, namespace), 0)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report["document_type"], "integrity_report")
                self.assertEqual(report["collection"]["status"], "success")
                self.assertEqual(report["collection"]["original_status"], "completed")
                self.assertEqual(report["integrity"]["verification_status"], "verified")
                self.assertEqual(report["integrity"]["file_count"], 1)

    def test_integrity_report_summary_reader_supports_v2_and_legacy(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            root = Path(temporary_directory)
            v2_path = root / "integrity-v2.json"
            v2_path.write_text(
                json.dumps(
                    {
                        "schema_version": "2.0",
                        "document_type": "integrity_report",
                        "metadata": {
                            "artifact_id": "A02",
                            "artifact_name": "Running Processes",
                        },
                        "collection": {
                            "status": None,
                            "original_status": "completed",
                        },
                        "integrity": {
                            "verification_status": "verified",
                            "files": [],
                        },
                        "diagnostics": {
                            "errors": ["synthetic diagnostic"],
                            "warnings": [],
                            "limitations": [],
                        },
                    }
                ),
                encoding="utf-8",
            )
            legacy_path = root / "integrity-legacy.json"
            legacy_path.write_text(
                json.dumps(
                    {
                        "collection_status": "partial",
                        "verification_status": "failed",
                    }
                ),
                encoding="utf-8",
            )

            v2_summary = GuiCollectorAdapter._read_json_summary(v2_path)
            legacy_summary = GuiCollectorAdapter._read_json_summary(legacy_path)

        self.assertIsNotNone(v2_summary)
        self.assertEqual(v2_summary["collection_status"], "completed")
        self.assertEqual(v2_summary["verification_status"], "verified")
        self.assertEqual(v2_summary["artifact_id"], "A02")
        self.assertEqual(v2_summary["errors"], ["synthetic diagnostic"])
        self.assertEqual(legacy_summary["collection_status"], "partial")
        self.assertEqual(legacy_summary["verification_status"], "failed")


class CaseDetailsServiceTests(ServiceTestCase):
    def test_case_snapshot_uses_recorded_run_jobs_paths_counts_and_blockers(self) -> None:
        storage_parent = self.temporary_path / "evidence"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Details fixture", "DETAIL-001", "Recorded examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case,
            storage_parent,
            self.database,
            self.audit,
            cases,
        )
        plan = self.acquisition.build_plan("Custom", {"A02", "A10"})
        layout = build_run_layout(storage_parent, case, plan, self.registry)
        run_path = GuiRunStore(self.database, self.audit, self.registry).create_run(
            case,
            plan,
            layout,
            storage_confirmed=False,
        )
        with self.database.transaction() as connection:
            connection.execute(
                "UPDATE runs SET status='partial', started_at=?, completed_at=?, error_summary=? "
                "WHERE run_id=?",
                ("2025-01-02T03:04:05+00:00", "2025-01-02T03:05:05+00:00", "Fixture partial result", layout.run_id),
            )
            connection.execute(
                "UPDATE run_jobs SET status='partial', error_text=? WHERE run_id=? AND artifact_id='A02'",
                ("Fixture result needs review", layout.run_id),
            )

        snapshot = load_case_details(self.database, cases, case.case_id)
        self.assertEqual(snapshot.case.name, "Details fixture")
        self.assertEqual(snapshot.case.examiner, "Recorded examiner")
        self.assertTrue(snapshot.output_available)
        self.assertEqual(len(snapshot.runs), 1)
        run = snapshot.runs[0]
        self.assertEqual(run.output_path, run_path)
        self.assertEqual(
            run.selected_artifacts,
            (
                ("A02", self.registry.by_id["A02"].name),
                ("A10", self.registry.by_id["A10"].name),
            ),
        )
        counts = dict(run.counts)
        self.assertEqual(counts["selected"], 2)
        self.assertEqual(counts["partial"], 1)
        self.assertEqual(len(run.jobs), 1)
        self.assertEqual(run.jobs[0].destination, str(layout.destinations["A02"].directory))
        self.assertIn("Fixture result needs review", run.jobs[0].error)
        self.assertEqual(run.blocked_artifacts[0].artifact_id, "A10")
        self.assertIn("A08", run.blocked_artifacts[0].reason)

    def test_case_snapshot_groups_discovered_outputs_once_per_run(self) -> None:
        storage_parent = self.temporary_path / "evidence"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Output fixture", "OUTPUT-001", "Examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case,
            storage_parent,
            self.database,
            self.audit,
            cases,
        )
        plan = self.acquisition.build_plan("Custom", {"A02"})
        layout = build_run_layout(storage_parent, case, plan, self.registry)
        GuiRunStore(self.database, self.audit, self.registry).create_run(
            case,
            plan,
            layout,
            storage_confirmed=False,
        )
        output_path = layout.destinations["A02"].directory / "fixture-output.json"
        output_path.write_text("{}", encoding="utf-8")
        cache = {}

        snapshot = load_case_details(
            self.database,
            cases,
            case.case_id,
            output_discovery=OutputDiscoveryService(self.database, self.registry),
            output_cache=cache,
        )

        self.assertEqual(len(snapshot.runs), 1)
        job = snapshot.runs[0].jobs[0]
        self.assertEqual(job.artifact_id, "A02")
        self.assertEqual(job.discovered_output_files, (str(output_path),))
        self.assertEqual(
            set(cache),
            {(case.case_id, layout.run_id, str(layout.run_path))},
        )

    def test_new_run_folder_collision_adds_internal_id_suffix(self) -> None:
        storage_parent = self.temporary_path / "evidence"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Collision fixture", "COLLISION-01", "Examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case,
            storage_parent,
            self.database,
            self.audit,
            cases,
        )
        plan = self.acquisition.build_plan("Custom", {"A02"})
        run_store = GuiRunStore(self.database, self.audit, self.registry)

        with patch(
            "GUI.services.gui_acquisition.utc_now",
            return_value="2026-12-22T10:00:00+00:00",
        ):
            first_layout = build_run_layout(storage_parent, case, plan, self.registry)
            first_path = run_store.create_run(
                case,
                plan,
                first_layout,
                storage_confirmed=False,
            )
            second_layout = build_run_layout(storage_parent, case, plan, self.registry)
            second_path = run_store.create_run(
                case,
                plan,
                second_layout,
                storage_confirmed=False,
            )

        self.assertNotEqual(first_layout.run_id, second_layout.run_id)
        self.assertNotEqual(first_path, second_path)
        first_log = first_layout.case_root / "logs" / f"{first_path.name}.log"
        second_log = second_layout.case_root / "logs" / f"{second_path.name}.log"
        self.assertTrue(first_log.is_file())
        self.assertTrue(second_log.is_file())
        self.assertNotEqual(first_log, second_log)
        for layout, run_path in ((first_layout, first_path), (second_layout, second_path)):
            manifest = json.loads((run_path / "run.json").read_text(encoding="utf-8"))
            self.assertEqual(manifest["run_reference"], run_path.name)
        self.assertTrue(
            second_path.name.endswith(f"-{second_layout.run_id[-6:].upper()}")
        )
        with self.database.connect() as connection:
            saved_path = connection.execute(
                "SELECT output_path FROM runs WHERE run_id=?",
                (second_layout.run_id,),
            ).fetchone()["output_path"]
        self.assertEqual(Path(saved_path), second_path)

    def test_log_names_match_quick_standard_and_custom_run_folders(self) -> None:
        storage_parent = self.temporary_path / "profile-evidence"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Profile fixture", "000121", "Examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case,
            storage_parent,
            self.database,
            self.audit,
            cases,
        )
        run_store = GuiRunStore(self.database, self.audit, self.registry)

        with patch(
            "GUI.services.gui_acquisition.utc_now",
            return_value="2026-12-22T13:37:49+00:00",
        ):
            for profile, selection in (
                ("Quick", None),
                ("Standard", None),
                ("Custom", {"A02"}),
            ):
                plan = self.acquisition.build_plan(profile, selection)
                layout = build_run_layout(storage_parent, case, plan, self.registry)
                run_path = run_store.create_run(
                    case,
                    plan,
                    layout,
                    storage_confirmed=False,
                )
                expected_code = {"Quick": "QCK", "Standard": "STD", "Custom": "CUS"}[profile]
                self.assertIn(f"-{expected_code}-20261222-133749", run_path.name)
                self.assertTrue((layout.case_root / "logs" / f"{run_path.name}.log").is_file())

    def test_log_collision_does_not_overwrite_existing_log(self) -> None:
        storage_parent = self.temporary_path / "collision-evidence"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Log collision fixture", "COLLISION-LOG", "Examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case,
            storage_parent,
            self.database,
            self.audit,
            cases,
        )
        plan = self.acquisition.build_plan("Custom", {"A02"})
        layout = build_run_layout(storage_parent, case, plan, self.registry)
        logs = layout.case_root / "logs"
        logs.mkdir(parents=True, exist_ok=True)
        existing_log = logs / f"{layout.run_path.name}.log"
        existing_log.write_text("historical log\n", encoding="utf-8")

        with self.assertRaisesRegex(ServiceError, "will not be overwritten"):
            GuiRunStore(self.database, self.audit, self.registry).create_run(
                case,
                plan,
                layout,
                storage_confirmed=False,
            )

        self.assertEqual(existing_log.read_text(encoding="utf-8"), "historical log\n")
        self.assertFalse(layout.run_path.exists())

    def test_historical_uuid_log_path_remains_supported(self) -> None:
        run_path = self.temporary_path / "historical-run"
        run_path.mkdir()
        case_path = self.temporary_path / "historical-case"
        logs = case_path / "logs"
        logs.mkdir(parents=True)
        run_id = "e2e035fc9bc84314ba6c2e9204a15e0e"
        (run_path / "run.json").write_text(
            json.dumps({"run_id": run_id, "case_path": str(case_path)}),
            encoding="utf-8",
        )

        GuiRunStore.append_log(run_path, "historical append")

        self.assertEqual(
            (logs / f"RUN-{run_id}.log").read_text(encoding="utf-8"),
            "historical append\n",
        )


class RegistryAndAcquisitionTests(ServiceTestCase):
    def test_release_inventory_and_profiles_match_approved_scope(self) -> None:
        self.assertEqual(len(self.registry.artifacts), 50)
        self.assertEqual(self.registry.quick_ids, EXPECTED_QUICK)
        self.assertEqual(self.registry.standard_ids, tuple(item.artifact_id for item in self.registry.artifacts))
        self.assertTrue(all(item.requires_elevation for item in self.registry.artifacts))
        self.assertEqual(
            {item.artifact_id for item in self.registry.artifacts if item.readiness_status == "blocked"},
            EXPECTED_BLOCKED,
        )
        self.assertTrue(all(item.enabled for item in self.registry.artifacts))
        self.assertTrue(
            all(
                set(item.details) == {"what", "source", "output", "requirements"}
                and all(value.strip() for value in item.details.values())
                for item in self.registry.artifacts
            )
        )
        self.assertIn("thread", self.registry.by_id["A02"].details["what"].casefold())
        self.assertIn("Enum\\USBSTOR", self.registry.by_id["A10"].details["source"])
        self.assertIn("A09", self.registry.by_id["A28"].details["source"])

    def test_standard_blocks_dependents_until_run_local_prerequisites_are_validated(self) -> None:
        plan = self.acquisition.build_plan("Standard")
        self.assertEqual(len(plan.selected_ids), 50)
        self.assertEqual(set(plan.scheduled_ids), set(self.registry.standard_ids) - EXPECTED_BLOCKED)
        self.assertEqual({item.artifact_id for item in plan.blocked}, EXPECTED_BLOCKED)
        self.assertTrue(all("has not been collected and validated" in item.reason for item in plan.blocked))
        self.assertTrue(
            all(
                self.acquisition.prerequisite_service.is_route_supported(item.artifact_id)
                for item in plan.blocked
            )
        )

    def test_custom_prerequisite_consumer_waits_for_a_run_local_export(self) -> None:
        without_a08 = self.acquisition.build_plan("Custom", {"A10"})
        self.assertEqual(without_a08.scheduled_ids, ())
        self.assertEqual(without_a08.blocked[0].artifact_id, "A10")
        self.assertIn("A08", without_a08.blocked[0].reason)
        self.assertTrue(self.acquisition.prerequisite_service.is_route_supported("A10"))

        with_a08 = self.acquisition.build_plan("Custom", {"A08", "A10"})
        self.assertEqual(with_a08.scheduled_ids, ("A08",))
        self.assertEqual(with_a08.blocked[0].artifact_id, "A10")

    def test_a12_and_a13_have_distinct_prerequisite_requirements(self) -> None:
        service = self.acquisition.prerequisite_service
        self.assertEqual(self.registry.by_id["A12"].name, "Shimcache and AppCompatCache")
        self.assertEqual(self.registry.by_id["A12"].prerequisites, ("A08",))
        self.assertEqual(service.input_requirements("A12")["A08"]["required_hives"], ("SYSTEM",))
        self.assertEqual(self.registry.by_id["A13"].name, "Amcache")
        self.assertEqual(self.registry.by_id["A13"].prerequisites, ())
        self.assertEqual(service.assess(("A13",)).required_ids, ())

    def test_a28_waits_for_a09_security_and_system_exports(self) -> None:
        self.assertEqual(self.registry.by_id["A28"].prerequisites, ("A09",))
        plan = self.acquisition.build_plan("Custom", {"A28"})
        self.assertFalse(plan.requires_a09_confirmation)
        self.assertEqual(plan.scheduled_ids, ())
        self.assertEqual(plan.blocked[0].artifact_id, "A28")

        confirmed = self.acquisition.build_plan("Custom", {"A28"}, confirm_a09=True)
        self.assertFalse(confirmed.requires_a09_confirmation)
        self.assertEqual(confirmed.scheduled_ids, ())
        self.assertEqual(confirmed.blocked[0].artifact_id, "A28")
        self.assertIn("A09", confirmed.blocked[0].reason)
        self.assertEqual(
            self.acquisition.prerequisite_service.input_requirements("A28")["A09"],
            ("Security.evtx", "System.evtx"),
        )

    def test_prerequisite_graph_deduplicates_shared_and_resolves_a28_to_a09_only(self) -> None:
        service = self.acquisition.prerequisite_service

        independent = service.assess(("A02",))
        self.assertEqual(independent.required_ids, ())
        self.assertEqual(independent.links, ())
        self.assertTrue(service.is_route_supported("A02"))
        self.assertTrue(service.is_route_supported("A10"))

        shared = service.assess(("A10", "A49", "A56"))
        self.assertEqual(shared.required_ids, ("A08",))
        self.assertEqual(
            {(link.dependent_id, link.prerequisite_id) for link in shared.links},
            {("A10", "A08"), ("A49", "A08"), ("A56", "A08")},
        )

        a28 = service.assess(("A28",))
        self.assertEqual(a28.required_ids, ("A09",))
        self.assertEqual(
            {(link.dependent_id, link.prerequisite_id) for link in a28.links},
            {("A28", "A09")},
        )

    def test_prerequisite_graph_rejects_cycles(self) -> None:
        cyclic_artifacts = [
            replace(artifact, prerequisites=("A03",))
            if artifact.artifact_id == "A02"
            else replace(artifact, prerequisites=("A02",))
            if artifact.artifact_id == "A03"
            else artifact
            for artifact in self.registry.artifacts
        ]
        registry = ArtifactRegistry(
            cyclic_artifacts,
            {
                "quick": self.registry.quick_ids,
                "standard": self.registry.standard_ids,
                "full": "disabled",
            },
        )
        service = PrerequisiteService(registry)
        with self.assertRaisesRegex(ServiceError, r"A02 -> A03 -> A02"):
            service.assess(("A02",))


class PrerequisiteInputTests(ServiceTestCase):
    def _context(self, path: Path, run_id: str, case_id: str) -> None:
        path.write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "run_id": run_id,
                    "case_id": case_id,
                    "source_computer": "FixtureHost",
                    "captured_at_utc": datetime.now(timezone.utc).isoformat(),
                    "profiles": [],
                }
            ),
            encoding="utf-8",
        )

    def _record(self, path: Path, name: str, channel: str | None = None) -> dict[str, object]:
        payload = path.read_bytes()
        record: dict[str, object] = {
            "saved_as": str(path),
            "status": "collected",
            "size": len(payload),
            "sha256": hashlib.sha256(payload).hexdigest(),
            "collected_at": datetime.now(timezone.utc).isoformat(),
        }
        if channel is None:
            record["hive"] = name
        else:
            record["channel"] = channel
        return record

    def test_embedded_prerequisite_contracts_match_generated_names_and_directories(self) -> None:
        expected_names = {
            "A08": "A08_registry_hives_manifest.json",
            "A09": "A09_windows_event_logs_exports.json",
        }
        self.assertEqual(len(self.registry.artifacts), 50)
        for artifact_id in sorted(EXPECTED_BLOCKED):
            artifact = self.registry.by_id[artifact_id]
            source = (
                PROJECT_ROOT / artifact.directory / "collector.py"
            ).read_text(encoding="utf-8-sig")
            with self.subTest(artifact_id=artifact_id):
                self.assertTrue(artifact.prerequisites)
                for prerequisite_id in artifact.prerequisites:
                    filename = expected_names[prerequisite_id]
                    prerequisite = self.registry.by_id[prerequisite_id]
                    self.assertEqual(
                        build_output_filename(
                            prerequisite_id,
                            prerequisite.name,
                            "manifest" if prerequisite_id == "A08" else "exports",
                        ),
                        filename,
                    )
                    self.assertIn(filename, source)
                    self.assertEqual(
                        artifact_result_folder_name(prerequisite),
                        f"{prerequisite_id} - {prerequisite.name}",
                    )

    def test_prerequisite_report_display_labels_keep_physical_paths(self) -> None:
        cases = (
            (
                "A08",
                "Registry Hives",
                "A08_registry_hives_manifest.json",
                "Registry Hives - Manifest.json",
            ),
            (
                "A09",
                "Windows Event Logs",
                "A09_windows_event_logs_exports.json",
                "Windows Event Logs - Exports.json",
            ),
        )
        root = self.temporary_path / "synthetic-run"
        service = OutputDiscoveryService(self.database, self.registry)
        for artifact_id, artifact_name, physical_name, display_name in cases:
            artifact = self.registry.by_id[artifact_id]
            output_directory = (
                root
                / "Prerequisite Artifact Result"
                / artifact_result_folder_name(artifact)
            )
            output_directory.mkdir(parents=True)
            physical_path = output_directory / physical_name
            physical_path.write_text("{}", encoding="utf-8")

            output = next(
                item
                for item in service.list_files(root)
                if item.path == physical_path.resolve()
            )

            self.assertEqual(output.artifact_id, artifact_id)
            self.assertEqual(output.path.name, physical_name)
            self.assertEqual(
                output.display_label,
                f"{artifact_id} · {artifact_name} — {display_name}",
            )

    def test_v2_a08_and_a09_manifests_remain_usable_as_prerequisite_inputs(self) -> None:
        run_id = "fixture-run-v2"
        case_id = "fixture-case-v2"

        a08_root = self.temporary_path / "A08 Registry Hives_Result"
        a08_files = a08_root / "Registry Hives_Files"
        a08_files.mkdir(parents=True)
        hive = a08_files / "SYSTEM"
        hive.write_bytes(b"regf controlled fixture")
        a08_context = a08_root / "custos_prerequisite_context.json"
        self._context(a08_context, run_id, case_id)
        (a08_root / "A08_registry_hives_manifest.json").write_text(
            json.dumps(
                {
                    "document_type": "artifact_data",
                    "metadata": {},
                    "collection": {
                        "status": None,
                        "original_status": "collected",
                    },
                    "data": {
                        "utc": datetime.now(timezone.utc).isoformat(),
                        "records": [self._record(hive, "SYSTEM")],
                    },
                    "diagnostics": {"errors": [], "warnings": [], "limitations": []},
                }
            ),
            encoding="utf-8",
        )
        a08 = validate_a08_exports(
            a08_root,
            a08_context,
            required_hives=("SYSTEM",),
            parser_factory=lambda path: Path(path).read_bytes(),
            expected_run_id=run_id,
            expected_case_id=case_id,
            expected_computer="FixtureHost",
        )
        self.assertEqual(a08.hives["SYSTEM"], hive.resolve())
        for filename in (
            "A08 - Registry Hives - Manifest.json",
            "Registry Hives - Manifest.json",
        ):
            alternate_root = self.temporary_path / f"a08-{filename.replace(' ', '-')}"
            shutil.copytree(a08_root, alternate_root)
            alternate_manifest = alternate_root / filename
            (alternate_root / "A08_registry_hives_manifest.json").replace(alternate_manifest)
            alternate_document = json.loads(alternate_manifest.read_text(encoding="utf-8"))
            for record in alternate_document["data"]["records"]:
                record["saved_as"] = str(
                    alternate_root / "Registry Hives_Files" / "SYSTEM"
                )
            alternate_manifest.write_text(json.dumps(alternate_document), encoding="utf-8")
            alternate = validate_a08_exports(
                alternate_root,
                alternate_root / "custos_prerequisite_context.json",
                required_hives=("SYSTEM",),
                parser_factory=lambda path: Path(path).read_bytes(),
                expected_run_id=run_id,
                expected_case_id=case_id,
                expected_computer="FixtureHost",
            )
            self.assertEqual(alternate.hives["SYSTEM"], (alternate_root / "Registry Hives_Files" / "SYSTEM").resolve())
        (a08_root / "Registry Hive_Output.json").write_text(
            (a08_root / "A08_registry_hives_manifest.json").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(PrerequisiteInputError, "ambiguous"):
            validate_a08_exports(
                a08_root,
                a08_context,
                required_hives=("SYSTEM",),
                parser_factory=lambda path: Path(path).read_bytes(),
                expected_run_id=run_id,
                expected_case_id=case_id,
                expected_computer="FixtureHost",
            )

        a09_root = self.temporary_path / "A09 Windows Event Logs_Result"
        a09_files = a09_root / "Windows Event Logs_Files"
        a09_files.mkdir(parents=True)
        evtx = a09_files / "Security.evtx"
        evtx.write_bytes(b"ElfFile controlled fixture")
        a09_context = a09_root / "custos_prerequisite_context.json"
        self._context(a09_context, run_id, case_id)
        (a09_root / "A09_windows_event_logs_exports.json").write_text(
            json.dumps(
                {
                    "schema_version": "2.0",
                    "document_type": "artifact_data",
                    "metadata": {},
                    "collection": {"status": "partial"},
                    "data": {
                        "utc": datetime.now(timezone.utc).isoformat(),
                        "evtx_exports": [self._record(evtx, evtx.name, "Security")],
                    },
                    "diagnostics": {"errors": [], "warnings": [], "limitations": []},
                }
            ),
            encoding="utf-8",
        )
        a09 = validate_a09_exports(
            a09_root,
            a09_context,
            ("Security.evtx",),
            expected_run_id=run_id,
            expected_case_id=case_id,
            expected_computer="FixtureHost",
            check_readability=False,
        )
        self.assertEqual(a09["Security.evtx"], evtx.resolve())
        for filename in (
            "A09 - Windows Event Logs - Exports.json",
            "Windows Event Logs - Exports.json",
        ):
            alternate_root = self.temporary_path / f"a09-{filename.replace(' ', '-')}"
            shutil.copytree(a09_root, alternate_root)
            alternate_manifest = alternate_root / filename
            (alternate_root / "A09_windows_event_logs_exports.json").replace(alternate_manifest)
            alternate_document = json.loads(alternate_manifest.read_text(encoding="utf-8"))
            for record in alternate_document["data"]["evtx_exports"]:
                record["saved_as"] = str(
                    alternate_root / "Windows Event Logs_Files" / "Security.evtx"
                )
            alternate_manifest.write_text(json.dumps(alternate_document), encoding="utf-8")
            alternate = validate_a09_exports(
                alternate_root,
                alternate_root / "custos_prerequisite_context.json",
                ("Security.evtx",),
                expected_run_id=run_id,
                expected_case_id=case_id,
                expected_computer="FixtureHost",
                check_readability=False,
            )
            self.assertEqual(
                alternate["Security.evtx"],
                (alternate_root / "Windows Event Logs_Files" / "Security.evtx").resolve(),
            )
        (a09_root / "Windows Event Logs_Output.json").write_text(
            (a09_root / "A09_windows_event_logs_exports.json").read_text(
                encoding="utf-8"
            ),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(PrerequisiteInputError, "ambiguous"):
            validate_a09_exports(
                a09_root,
                a09_context,
                ("Security.evtx",),
                expected_run_id=run_id,
                expected_case_id=case_id,
                expected_computer="FixtureHost",
                check_readability=False,
            )

    def test_explicit_a08_input_requires_exact_hive_export_and_validates_fixture(self) -> None:
        root = self.temporary_path / "Evidence Ω with spaces" / "A08 Registry Hives_Result"
        files = root / "Registry Hives_Files"
        files.mkdir(parents=True)
        hive = files / "SYSTEM"
        hive.write_bytes(b"regf controlled fixture")
        context = root / "custos_prerequisite_context.json"
        run_id = "fixture-run-a08"
        case_id = "fixture-case-a08"
        self._context(context, run_id, case_id)
        (root / "Registry Hive_Output.json").write_text(
            json.dumps(
                {
                    "status": "collected",
                    "utc": datetime.now(timezone.utc).isoformat(),
                    "records": [self._record(hive, "SYSTEM")],
                }
            ),
            encoding="utf-8",
        )
        arguments = [
            "collector.py",
            "--custos-a08-input-dir",
            str(root),
            "--custos-a08-context",
            str(context),
            "--custos-a08-hive",
            f"SYSTEM={hive}",
        ]
        with (
            patch("GUI.services.prerequisite_inputs.sys.argv", arguments),
            patch.dict(
                os.environ,
                {
                    "CUSTOS_RUN_ID": run_id,
                    "CUSTOS_CASE_ID": case_id,
                    "CUSTOS_SOURCE_COMPUTER": "FixtureHost",
                },
            ),
        ):
            validated = explicit_a08_inputs_from_argv(
                PROJECT_ROOT,
                required_hives=("SYSTEM",),
                parser_factory=lambda path: Path(path).read_bytes(),
            )
        self.assertIsNotNone(validated)
        self.assertEqual(validated.hives["SYSTEM"], hive.resolve())

        unrelated = files / "SYSTEM-copy"
        unrelated.write_bytes(hive.read_bytes())
        arguments[-1] = f"SYSTEM={unrelated}"
        with (
            patch("GUI.services.prerequisite_inputs.sys.argv", arguments),
            patch.dict(
                os.environ,
                {
                    "CUSTOS_RUN_ID": run_id,
                    "CUSTOS_CASE_ID": case_id,
                    "CUSTOS_SOURCE_COMPUTER": "FixtureHost",
                },
            ),
            self.assertRaisesRegex(PrerequisiteInputError, "do not match"),
        ):
            explicit_a08_inputs_from_argv(
                PROJECT_ROOT,
                required_hives=("SYSTEM",),
                parser_factory=lambda path: Path(path).read_bytes(),
            )

        arguments[-1] = f"SYSTEM={files / 'missing-SYSTEM'}"
        with (
            patch("GUI.services.prerequisite_inputs.sys.argv", arguments),
            patch.dict(
                os.environ,
                {
                    "CUSTOS_RUN_ID": run_id,
                    "CUSTOS_CASE_ID": case_id,
                    "CUSTOS_SOURCE_COMPUTER": "FixtureHost",
                },
            ),
            self.assertRaisesRegex(PrerequisiteInputError, "path is unavailable"),
        ):
            explicit_a08_inputs_from_argv(
                PROJECT_ROOT,
                required_hives=("SYSTEM",),
                parser_factory=lambda path: Path(path).read_bytes(),
            )

        corrupted_hive = bytearray(hive.read_bytes())
        corrupted_hive[-1] ^= 1
        hive.write_bytes(corrupted_hive)
        arguments[-1] = f"SYSTEM={hive}"
        with (
            patch("GUI.services.prerequisite_inputs.sys.argv", arguments),
            patch.dict(
                os.environ,
                {
                    "CUSTOS_RUN_ID": run_id,
                    "CUSTOS_CASE_ID": case_id,
                    "CUSTOS_SOURCE_COMPUTER": "FixtureHost",
                },
            ),
            self.assertRaisesRegex(PrerequisiteInputError, "SHA-256"),
        ):
            explicit_a08_inputs_from_argv(
                PROJECT_ROOT,
                required_hives=("SYSTEM",),
                parser_factory=lambda path: Path(path).read_bytes(),
            )

    def test_explicit_a09_inputs_validate_security_and_system_exports(self) -> None:
        root = self.temporary_path / "Evidence Ω with spaces" / "A09 Windows Event Logs_Result"
        files = root / "Windows Event Logs_Files"
        files.mkdir(parents=True)
        records: list[dict[str, object]] = []
        for channel in ("Security", "System"):
            path = files / f"{channel}.evtx"
            path.write_bytes(b"ElfFile controlled fixture " + channel.encode("ascii"))
            records.append(self._record(path, path.name, channel))
        context = root / "custos_prerequisite_context.json"
        run_id = "fixture-run-a09"
        case_id = "fixture-case-a09"
        self._context(context, run_id, case_id)
        (root / "Windows Event Logs_Output.json").write_text(
            json.dumps(
                {
                    "status": "collected",
                    "utc": datetime.now(timezone.utc).isoformat(),
                    "records": records,
                }
            ),
            encoding="utf-8",
        )
        arguments = [
            "collector.py",
            "--custos-a09-input-dir",
            str(root),
            "--custos-a09-context",
            str(context),
            "--custos-a09-evtx",
            f"Security.evtx={files / 'Security.evtx'}",
            "--custos-a09-evtx",
            f"System.evtx={files / 'System.evtx'}",
        ]
        probe = subprocess.CompletedProcess([], 0, stdout="", stderr="")
        with (
            patch("GUI.services.prerequisite_inputs.sys.argv", arguments),
            patch("GUI.services.prerequisite_inputs.shutil.which", return_value="wevtutil"),
            patch("GUI.services.prerequisite_inputs.subprocess.run", return_value=probe),
            patch.dict(
                os.environ,
                {
                    "CUSTOS_RUN_ID": run_id,
                    "CUSTOS_CASE_ID": case_id,
                    "CUSTOS_SOURCE_COMPUTER": "FixtureHost",
                },
            ),
        ):
            validated = explicit_a09_inputs_from_argv(
                PROJECT_ROOT,
                ("Security.evtx", "System.evtx"),
            )
        self.assertEqual(
            validated,
            {
                "Security.evtx": (files / "Security.evtx").resolve(),
                "System.evtx": (files / "System.evtx").resolve(),
            },
        )
        security_export = files / "Security.evtx"
        corrupted_export = bytearray(security_export.read_bytes())
        corrupted_export[-1] ^= 1
        security_export.write_bytes(corrupted_export)
        with (
            patch("GUI.services.prerequisite_inputs.sys.argv", arguments),
            patch("GUI.services.prerequisite_inputs.shutil.which", return_value="wevtutil"),
            patch("GUI.services.prerequisite_inputs.subprocess.run", return_value=probe),
            patch.dict(
                os.environ,
                {
                    "CUSTOS_RUN_ID": run_id,
                    "CUSTOS_CASE_ID": case_id,
                    "CUSTOS_SOURCE_COMPUTER": "FixtureHost",
                },
            ),
            self.assertRaisesRegex(PrerequisiteInputError, "SHA-256"),
        ):
            explicit_a09_inputs_from_argv(
                PROJECT_ROOT,
                ("Security.evtx", "System.evtx"),
            )

    def test_a12_uses_explicit_system_hive_without_launching_another_a08_collection(self) -> None:
        root = self.temporary_path / "Evidence Ω with spaces" / "A08 Registry Hives_Result"
        files = root / "Registry Hives_Files"
        files.mkdir(parents=True)
        hive = files / "SYSTEM"
        hive.write_bytes(b"regf controlled fixture")
        context = root / "custos_prerequisite_context.json"
        run_id = "fixture-run-a12"
        case_id = "fixture-case-a12"
        self._context(context, run_id, case_id)
        (root / "Registry Hive_Output.json").write_text(
            json.dumps(
                {
                    "status": "collected",
                    "utc": datetime.now(timezone.utc).isoformat(),
                    "records": [self._record(hive, "SYSTEM")],
                }
            ),
            encoding="utf-8",
        )
        collector_path = PROJECT_ROOT / self.registry.by_id["A12"].directory / "collector.py"
        spec = importlib.util.spec_from_file_location("custos_a12_fixture_collector", collector_path)
        if spec is None or spec.loader is None:
            self.fail(f"Could not load the A12 collector from {collector_path}")
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        output = self.temporary_path / "A12 Result"
        arguments = [
            str(collector_path),
            "--custos-a08-input-dir",
            str(root),
            "--custos-a08-context",
            str(context),
            "--custos-a08-hive",
            f"SYSTEM={hive}",
        ]

        def run_fixture_tool(tool_arguments: list[str], **_kwargs) -> subprocess.CompletedProcess[str]:
            output_directory = Path(tool_arguments[tool_arguments.index("--csv") + 1])
            output_directory.mkdir(parents=True, exist_ok=True)
            (output_directory / "fixture.csv").write_text(
                "Path,Last Modified\r\nC:\\fixture,2025-01-01\r\n",
                encoding="utf-8",
            )
            return subprocess.CompletedProcess(tool_arguments, 0, stdout="", stderr="")

        with (
            patch("GUI.services.prerequisite_inputs.sys.argv", arguments),
            patch.dict(
                os.environ,
                {
                    "CUSTOS_RUN_ID": run_id,
                    "CUSTOS_CASE_ID": case_id,
                    "CUSTOS_SOURCE_COMPUTER": "FixtureHost",
                },
            ),
            patch.object(collector, "DST", str(output)),
            patch.object(collector, "TOOL", "fixture-AppCompatCacheParser.exe"),
            patch.object(collector, "ensure_a08_inputs", side_effect=AssertionError("fallback ran")),
            patch.object(collector.Registry, "Registry", lambda path: Path(path).read_bytes()),
            patch.object(collector.subprocess, "run", side_effect=run_fixture_tool),
        ):
            result = collector.collect()

        self.assertEqual(result["status"], "collected")
        self.assertEqual(Path(result["source_hive"]), hive.resolve())
        self.assertEqual(result["count"], 1)

    def test_prerequisite_tool_diagnostics_are_specific_to_the_project_root(self) -> None:
        service = PrerequisiteService(self.registry, self.temporary_path)
        issues = service.tool_issues("A32")
        self.assertIn(
            "RECmd.exe is missing at _tools\\RECmd\\RECmd\\RECmd.exe",
            issues,
        )
        self.assertIn(
            "RECmd UserActivity batch is missing at "
            "_tools\\RECmd\\RECmd\\BatchExamples\\UserActivity.reb",
            issues,
        )
        self.assertEqual(service.tool_issues("A02"), ())

    def test_direct_process_invocation_routes_outputs_and_requires_a28_consent(self) -> None:
        run_path = self.temporary_path / "case" / "runs" / "run"
        (run_path / "artifacts").mkdir(parents=True)
        runner = ProcessRunner(PROJECT_ROOT, python_executable="python-test")

        process_artifact = self.registry.by_id["A02"]
        invocation = runner.build_invocation(process_artifact, run_path)
        output_dir = run_path / "artifacts" / "A02"
        self.assertEqual(invocation.executable, "python-test")
        self.assertEqual(
            Path(invocation.arguments[0]),
            (PROJECT_ROOT / process_artifact.directory / "collector.py").resolve(),
        )
        output_dir = Path(invocation.arguments[2]).parent
        self.assertEqual(
            invocation.arguments[1:],
            (
                "--output", str(output_dir / "A02_processes.json"),
                "--threads-output", str(output_dir / "A02_threads.json"),
            ),
        )
        self.assertNotIn("launch.bat", invocation.arguments[0])

        a28 = self.registry.by_id["A28"]
        with self.assertRaisesRegex(ServiceError, "explicit confirmation"):
            runner.build_invocation(a28, run_path)
        confirmed = runner.build_invocation(a28, run_path, confirm_a09=True)
        self.assertEqual(confirmed.stdin_payload, "Y\n")


class GuiAcquisitionIntegrationTests(ServiceTestCase):
    def test_artifact_result_folder_names_are_derived_from_registered_metadata(self) -> None:
        names = [
            artifact_result_folder_name(artifact)
            for artifact in self.registry.artifacts
        ]

        self.assertEqual(len(names), 50)
        self.assertEqual(len({name.casefold() for name in names}), 50)
        for artifact, name in zip(self.registry.artifacts, names, strict=True):
            self.assertEqual(name, f"{artifact.artifact_id} - {artifact.name}")
            self.assertNotIn("_Result", name)

    def test_v2_summary_promotes_confirmed_status_and_reads_diagnostics(self) -> None:
        report_path = self.temporary_path / "A04_dns_cache_inventory.json"
        report_path.write_text(
            json.dumps(
                {
                    "schema_version": "2.0",
                    "document_type": "artifact_data",
                    "metadata": {},
                    "collection": {"status": None, "original_status": "collected"},
                    "data": {"record_count": 0},
                    "diagnostics": {
                        "errors": [{"error_type": "fixture", "message": "fixture error"}],
                        "warnings": [],
                        "limitations": ["fixture limitation"],
                    },
                }
            ),
            encoding="utf-8",
        )
        destination = ArtifactDestination(report_path.parent, (report_path,))
        summary = GuiCollectorAdapter._summary(
            self.registry.by_id["A04"],
            destination,
            "",
        )
        self.assertEqual(summary.get("collection_status"), "succeeded")
        self.assertEqual(
            summary["errors"],
            [{"error_type": "fixture", "message": "fixture error"}],
        )
        self.assertEqual(summary["limitations"], ["fixture limitation"])
        self.assertEqual(
            GuiCollectorAdapter._collection_error_details(destination),
            (1, "fixture 1", ()),
        )

    def test_invocation_passes_folder_reference_without_replacing_internal_run_id(self) -> None:
        run_reference = "000121-QCK-20261222-133749"
        destination = ArtifactDestination(
            self.temporary_path
            / "case"
            / "acquisitions"
            / run_reference
            / "A02 - Running Processes",
            (
                self.temporary_path / "processes.json",
                self.temporary_path / "threads.json",
            ),
        )
        adapter = GuiCollectorAdapter(PROJECT_ROOT, python_executable=sys.executable)

        with patch("GUI.services.gui_acquisition.is_windows_administrator", return_value=False):
            invocation = adapter.build_invocation(
                self.registry.by_id["A02"],
                destination,
                run_id="e2e035fc9bc84314ba6c2e9204a15e0e",
            )

        self.assertEqual(
            invocation.environment["CUSTOS_ACQUISITION_RUN_REFERENCE"],
            run_reference,
        )
        self.assertEqual(
            invocation.environment["CUSTOS_RUN_ID"],
            "e2e035fc9bc84314ba6c2e9204a15e0e",
        )

    def test_standard_prerequisite_phase_does_not_queue_selected_artifacts(self) -> None:
        storage_parent = self.temporary_path / "Standard evidence"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Standard fixture", "STD-001", "Examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case, storage_parent, self.database, self.audit, cases
        )
        plan = self.acquisition.build_plan("Standard")
        self.assertEqual(len(plan.selected_ids), 50)
        self.assertTrue(plan.scheduled_ids)

        assessment = PrerequisiteService(self.registry).assess(plan.selected_ids)
        prerequisite_ids = tuple(dict.fromkeys(
            link.prerequisite_id for link in assessment.links
        ))
        self.assertEqual(set(prerequisite_ids), {"A08", "A09"})
        fulfilled_plan = AcquisitionPlan(
            profile="Standard",
            selected_ids=plan.selected_ids,
            scheduled_ids=tuple(
                artifact_id
                for artifact_id in plan.scheduled_ids
                if artifact_id not in prerequisite_ids
            ),
            blocked=(),
            warnings=(),
            requires_a09_confirmation=False,
            fulfilled_ids=prerequisite_ids,
        )
        fulfilled_layout = build_run_layout(
            storage_parent,
            case,
            fulfilled_plan,
            self.registry,
            prerequisite_ids,
        )
        for prerequisite_id in prerequisite_ids:
            self.assertEqual(
                fulfilled_layout.destinations[prerequisite_id],
                fulfilled_layout.prerequisite_destinations[prerequisite_id],
            )
        dependents_by_prerequisite = {
            prerequisite_id: tuple(dict.fromkeys(
                link.dependent_id
                for link in assessment.links
                if link.prerequisite_id == prerequisite_id
            ))
            for prerequisite_id in prerequisite_ids
        }
        layout = build_run_layout(
            storage_parent,
            case,
            plan,
            self.registry,
            prerequisite_ids,
        )
        run_store = GuiRunStore(self.database, self.audit, self.registry)
        run_path = run_store.create_run(
            case,
            plan,
            layout,
            storage_confirmed=False,
            prerequisite_dependents=dependents_by_prerequisite,
            prerequisites_only=True,
        )

        metadata = json.loads((run_path / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(len(metadata["selected_artifacts"]), 50)
        self.assertEqual(metadata["scheduled_jobs"], [])
        self.assertEqual(metadata["blocked"], [])
        self.assertEqual(
            tuple(item["artifact_id"] for item in metadata["required_prerequisite_jobs"]),
            prerequisite_ids,
        )
        self.assertTrue(
            all(destination.directory.is_dir()
                for destination in layout.prerequisite_destinations.values())
        )
        self.assertTrue(
            all(
                artifact_id in prerequisite_ids or not destination.directory.exists()
                for artifact_id, destination in layout.destinations.items()
            )
        )
        with self.database.connect() as connection:
            run = connection.execute(
                "SELECT scheduled_json, blocked_json FROM runs WHERE run_id=?",
                (layout.run_id,),
            ).fetchone()
            self.assertEqual(json.loads(run["scheduled_json"]), [])
            self.assertEqual(json.loads(run["blocked_json"]), [])
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM run_jobs WHERE run_id=?",
                    (layout.run_id,),
                ).fetchone()[0],
                0,
            )

    def test_a08_prerequisite_reserves_expected_folder_and_reuses_the_run(self) -> None:
        storage_parent = self.temporary_path / "Evidence Ω with spaces"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("A12 fixture", "A12-001", "Examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case, storage_parent, self.database, self.audit, cases
        )
        blocked_plan = self.acquisition.build_plan("Custom", {"A02", "A12"})
        layout = build_run_layout(
            storage_parent,
            case,
            blocked_plan,
            self.registry,
            ("A08",),
        )
        prerequisite_destination = layout.prerequisite_destinations["A08"].directory
        self.assertEqual(
            prerequisite_destination,
            layout.run_path
            / "Prerequisite Artifact Result"
            / "A08 - Registry Hives",
        )
        run_store = GuiRunStore(self.database, self.audit, self.registry)
        run_path = run_store.create_run(
            case,
            blocked_plan,
            layout,
            storage_confirmed=False,
            prerequisite_dependents={"A08": ("A12",)},
            prerequisites_only=True,
        )
        self.assertEqual(run_path, layout.run_path)
        self.assertTrue(prerequisite_destination.is_dir())
        metadata = json.loads((run_path / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(metadata["scheduled_jobs"], [])
        self.assertEqual(metadata["blocked"], [])
        with self.database.connect() as connection:
            self.assertEqual(
                connection.execute(
                    "SELECT COUNT(*) FROM run_jobs WHERE run_id=?",
                    (layout.run_id,),
                ).fetchone()[0],
                0,
            )

        ready_plan = AcquisitionPlan(
            profile="Custom",
            selected_ids=("A02", "A12"),
            scheduled_ids=("A02", "A12"),
            blocked=(),
            warnings=(),
            requires_a09_confirmation=False,
        )
        ready_layout = build_run_layout(
            storage_parent,
            case,
            ready_plan,
            self.registry,
            ("A08",),
            reuse=layout,
        )
        run_store.finish_prerequisite_job(
            layout.run_id,
            run_path,
            "A08",
            "succeeded",
            0,
            "fixture output",
            "",
        )
        input_paths = {
            "A08": prerequisite_destination,
            "A08_CONTEXT": prerequisite_destination / "custos_prerequisite_context.json",
            "A08_HIVE_SYSTEM": prerequisite_destination / "Registry Hives_Files" / "SYSTEM",
        }
        run_store.update_run_plan(
            layout.run_id,
            run_path,
            ready_plan,
            ready_layout,
            {"A12": input_paths},
        )
        metadata = json.loads((run_path / "run.json").read_text(encoding="utf-8"))
        self.assertEqual(
            tuple(item["artifact_id"] for item in metadata["scheduled_jobs"]),
            ("A02", "A12"),
        )
        a12_job = next(
            item for item in metadata["scheduled_jobs"] if item["artifact_id"] == "A12"
        )
        self.assertEqual(
            a12_job["prerequisite_inputs"]["A08_HIVE_SYSTEM"],
            str(input_paths["A08_HIVE_SYSTEM"]),
        )
        self.assertEqual(metadata["required_prerequisite_jobs"][0]["dependent_input_paths"]["A12"],
                         {key: str(value) for key, value in input_paths.items()})
        with self.database.connect() as connection:
            self.assertEqual(
                tuple(
                    row["artifact_id"]
                    for row in connection.execute(
                        "SELECT artifact_id FROM run_jobs WHERE run_id=? ORDER BY sequence",
                        (layout.run_id,),
                    )
                ),
                ("A02", "A12"),
            )

    def test_a12_invocation_passes_the_run_local_system_hive_path(self) -> None:
        adapter = GuiCollectorAdapter(PROJECT_ROOT, python_executable=sys.executable)
        destination = ArtifactDestination(self.temporary_path / "A12 Result")
        prerequisite_directory = self.temporary_path / "Prerequisite Artifact Result" / "A08 Result"
        context = prerequisite_directory / "custos_prerequisite_context.json"
        system_hive = prerequisite_directory / "Registry Hives_Files" / "SYSTEM"
        inputs = {
            "A08": prerequisite_directory,
            "A08_CONTEXT": context,
            "A08_HIVE_SYSTEM": system_hive,
        }
        with patch("GUI.services.gui_acquisition.is_windows_administrator", return_value=True):
            invocation = adapter.build_invocation(
                self.registry.by_id["A12"],
                destination,
                prerequisite_inputs=inputs,
                run_id="fixture-run",
                case_id="fixture-case",
            )
        self.assertEqual(invocation.arguments[0], str(PROJECT_ROOT / self.registry.by_id["A12"].directory / "collector.py"))
        self.assertIn("--custos-a08-input-dir", invocation.arguments)
        self.assertIn(str(prerequisite_directory), invocation.arguments)
        self.assertIn("--custos-a08-hive", invocation.arguments)
        self.assertIn(f"SYSTEM={system_hive}", invocation.arguments)

    def test_a28_invocation_passes_only_the_run_local_a09_event_log_exports(self) -> None:
        adapter = GuiCollectorAdapter(PROJECT_ROOT, python_executable=sys.executable)
        destination = ArtifactDestination(self.temporary_path / "A28 Result")
        prerequisite_directory = (
            self.temporary_path / "Prerequisite Artifact Result" / "A09 Windows Event Logs_Result"
        )
        security = prerequisite_directory / "Windows Event Logs_Files" / "Security.evtx"
        system = prerequisite_directory / "Windows Event Logs_Files" / "System.evtx"
        inputs = {
            "A09": prerequisite_directory,
            "A09_CONTEXT": prerequisite_directory / "custos_prerequisite_context.json",
            "A09_EVTX_Security.evtx": security,
            "A09_EVTX_System.evtx": system,
        }
        with patch("GUI.services.gui_acquisition.is_windows_administrator", return_value=True):
            invocation = adapter.build_invocation(
                self.registry.by_id["A28"],
                destination,
                confirm_a09=True,
                prerequisite_inputs=inputs,
                run_id="fixture-run-a28",
                case_id="fixture-case-a28",
            )
        self.assertIn("--custos-a09-input-dir", invocation.arguments)
        self.assertIn(str(prerequisite_directory), invocation.arguments)
        self.assertIn("--custos-a09-context", invocation.arguments)
        self.assertIn(f"Security.evtx={security}", invocation.arguments)
        self.assertIn(f"System.evtx={system}", invocation.arguments)
        self.assertNotIn("--custos-a08-input-dir", invocation.arguments)
        self.assertIsNone(invocation.stdin_payload)

    def test_a28_collector_uses_explicit_run_local_a09_exports(self) -> None:
        collector_path = PROJECT_ROOT / self.registry.by_id["A28"].directory / "collector.py"
        spec = importlib.util.spec_from_file_location("custos_a28_fixture_collector", collector_path)
        if spec is None or spec.loader is None:
            self.fail(f"Could not load the A28 collector from {collector_path}")
        collector = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(collector)
        root = self.temporary_path / "A28 Result"
        event_logs = {
            "Security.evtx": self.temporary_path / "active-run" / "Security.evtx",
            "System.evtx": self.temporary_path / "active-run" / "System.evtx",
        }
        for path in event_logs.values():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"fixture evtx")

        with (
            patch.object(collector, "DST", str(root)),
            patch(
                "GUI.services.prerequisite_inputs.explicit_a09_inputs_from_argv",
                return_value=event_logs,
            ) as explicit_inputs,
            patch.object(
                collector,
                "require_a09_evtx",
                side_effect=AssertionError("global prerequisite lookup ran"),
            ),
            patch.object(collector, "query_evtx", return_value=([], None, False)) as query_evtx,
        ):
            result = collector.collect()

        self.assertEqual(result["status"], "partial")
        self.assertFalse(result["enumeration_complete"])
        self.assertEqual(result["record_count"], 0)
        self.assertEqual(
            [call.args[0] for call in query_evtx.call_args_list],
            [event_logs["Security.evtx"]],
        )
        self.assertEqual(result["sources"][1]["status"], "excluded")
        self.assertFalse(any(root.rglob("*.evtx")))
        self.assertEqual(
            explicit_inputs.call_args.args[1],
            ("Security.evtx", "System.evtx"),
        )

    def test_new_case_layout_and_a02_file_arguments(self) -> None:
        storage_parent = self.temporary_path / "Music with spaces Ω"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Incident", "IR-002", "Examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case, storage_parent, self.database, self.audit, cases
        )
        case_root = case.storage_path
        self.assertEqual(case.storage_path, case_root)
        self.assertEqual(case_root.parent, storage_parent.resolve() / "Collected Artifacts")
        self.assertTrue(case_root.name.startswith("IR-002 - Examiner - "))
        self.assertRegex(case_root.name, r"^IR-002 - Examiner - \d{4}-\d{2}-\d{2} \d{2}-\d{2}-\d{2}$")
        self.assertTrue((case_root / "case.json").is_file())
        self.assertTrue((case_root / "logs").is_dir())
        self.assertTrue((case_root / "acquisitions").is_dir())

        plan = self.acquisition.build_plan("Custom", {"A02"})
        layout = build_run_layout(storage_parent, case, plan, self.registry)
        run_store = GuiRunStore(self.database, self.audit, self.registry)
        run_path = run_store.create_run(case, plan, layout, storage_confirmed=False)
        self.assertRegex(run_path.name, r"^IR-002-CUS-\d{8}-\d{6}$")
        self.assertNotEqual(run_path.name, layout.run_id)
        destination = layout.destinations["A02"]
        expected_run_path = run_path
        self.assertEqual(run_path, expected_run_path)
        self.assertEqual(
            destination.directory,
            expected_run_path / "A02 - Running Processes",
        )
        self.assertTrue(destination.directory.is_dir())
        self.assertEqual(
            destination.files,
            (
                destination.directory / "Running Processes - Inventory.json",
                destination.directory / "Running Processes - Threads.json",
            ),
        )
        self.assertEqual(
            [item.name for item in run_path.iterdir() if item.is_dir()],
            ["A02 - Running Processes"],
        )
        with self.database.connect() as connection:
            saved_run = connection.execute(
                "SELECT output_path FROM runs WHERE run_id=?",
                (layout.run_id,),
            ).fetchone()
        self.assertEqual(Path(saved_run["output_path"]), run_path)

        adapter = GuiCollectorAdapter(PROJECT_ROOT, python_executable=sys.executable)
        with patch("GUI.services.gui_acquisition.is_windows_administrator", return_value=False):
            invocation = adapter.build_invocation(self.registry.by_id["A02"], destination)
        self.assertEqual(invocation.arguments[0], "-m")
        request = decode_request(invocation.arguments[3])
        self.assertEqual(
            request["arguments"][1:],
            [
                "--output",
                str(destination.files[0]),
                "--threads-output",
                str(destination.files[1]),
            ],
        )
        control_directory = Path(invocation.arguments[5])
        self.addCleanup(adapter.cleanup_invocation, control_directory)
        destination.files[0].write_text(
            json.dumps(
                {
                    "collection_errors": [
                        {"error_type": "AccessDenied"},
                        {"error_type": "AccessDenied"},
                    ]
                }
            ),
            encoding="utf-8",
        )
        destination.files[1].write_text(
            json.dumps({"collection_errors": [{"error_type": "ThreadQueryError"}]}),
            encoding="utf-8",
        )
        (destination.directory / "Running Processes_Hash & Timestamp Report.json").write_text(
            json.dumps(
                {
                    "collection_status": "partial",
                    "verification_status": "verified",
                }
            ),
            encoding="utf-8",
        )
        result = adapter.interpret_result(
            self.registry.by_id["A02"],
            destination,
            1,
            '{"collection_status":"partial","collection_errors":3}',
            "AccessDenied",
        )
        self.assertEqual(result.status, "partial")
        self.assertIn("3 collection errors", result.reason)
        self.assertIn("AccessDenied 2", result.reason)
        self.assertIn("ThreadQueryError 1", result.reason)
        conflicting_result = adapter.interpret_result(
            self.registry.by_id["A02"],
            destination,
            1,
            '{"collection_status":"failed","error":"stdout failure"}',
            "",
        )
        self.assertEqual(conflicting_result.status, "failed")
        self.assertIn("stdout failure", conflicting_result.reason)

        a03_plan = self.acquisition.build_plan("Custom", {"A03"})
        a03_layout = build_run_layout(storage_parent, case, a03_plan, self.registry)
        with patch("GUI.services.gui_acquisition.is_windows_administrator", return_value=False):
            a03_invocation = adapter.build_invocation(
                self.registry.by_id["A03"],
                a03_layout.destinations["A03"],
            )
        self.assertEqual(
            decode_request(a03_invocation.arguments[3])["arguments"][1:],
            [
                "--output",
                str(a03_layout.destinations["A03"].files[0]),
            ],
        )
        self.addCleanup(
            adapter.cleanup_invocation,
            Path(a03_invocation.arguments[5]),
        )

        repeated_layout = build_run_layout(storage_parent, case, plan, self.registry)
        self.assertNotEqual(layout.run_path, repeated_layout.run_path)
        repeated_path = run_store.create_run(
            case, plan, repeated_layout, storage_confirmed=False
        )
        self.assertTrue((run_path / "run.json").is_file())
        self.assertTrue((repeated_path / "A02 - Running Processes").is_dir())

    def test_collector_results_preserve_failure_partial_empty_and_cancelled_states(self) -> None:
        adapter = GuiCollectorAdapter(PROJECT_ROOT, python_executable=sys.executable)

        ram_directory = self.temporary_path / "RAM_Result"
        ram_directory.mkdir()
        (ram_directory / "RAM_collection_fixture.json").write_text(
            json.dumps(
                {
                    "artifact_id": "A01",
                    "status": "failed",
                    "output": {
                        "image_path": str(ram_directory / "missing.raw"),
                        "format": "raw",
                    },
                    "tool_exit_code": None,
                    "errors": [
                        "Administrator access is required by this A01 launcher policy. No acquisition was started."
                    ],
                }
            ),
            encoding="utf-8",
        )
        failed = adapter.interpret_result(
            self.registry.by_id["A01"],
            ArtifactDestination(ram_directory),
            2,
            "",
            "",
        )
        self.assertEqual(failed.status, "failed")
        self.assertIn("Administrator access is required", failed.reason)
        self.assertNotIn("Collector reported failure", failed.reason)

        empty_directory = self.temporary_path / "DNS_Result"
        empty_directory.mkdir()
        empty_result = empty_directory / "A04_DNS Cache_Inventory.json"
        empty_result.write_text(
            json.dumps({"collection_status": "success", "records": []}),
            encoding="utf-8",
        )
        empty_success = adapter.interpret_result(
            self.registry.by_id["A04"],
            ArtifactDestination(empty_directory, (empty_result,)),
            0,
            "",
            "A harmless warning does not change collector status.",
        )
        self.assertEqual(empty_success.status, "succeeded")

        partial_directory = self.temporary_path / "Connections_Result"
        partial_directory.mkdir()
        partial_result = partial_directory / "A03_Network Connections_Inventory.json"
        partial_result.write_text(
            json.dumps(
                {
                    "status": "PARTIAL",
                    "errors": [{"source": "endpoint provider", "error": "Access denied."}],
                    "limitations": ["One endpoint provider returned incomplete results."],
                }
            ),
            encoding="utf-8",
        )
        partial = adapter.interpret_result(
            self.registry.by_id["A03"],
            ArtifactDestination(partial_directory, (partial_result,)),
            1,
            "",
            "",
        )
        self.assertEqual(partial.status, "partial")
        self.assertIn("endpoint provider: Access denied.", partial.reason)
        self.assertIn("incomplete results", partial.reason)

        completed_nonzero_directory = self.temporary_path / "Completed_Nonzero_Result"
        completed_nonzero_directory.mkdir()
        (completed_nonzero_directory / "completed_output.json").write_text(
            json.dumps({"status": "collected", "records": []}),
            encoding="utf-8",
        )
        completed_nonzero = adapter.interpret_result(
            self.registry.by_id["A87"],
            ArtifactDestination(completed_nonzero_directory),
            1,
            "",
            "integrity-report warning",
        )
        self.assertEqual(completed_nonzero.status, "succeeded")

        overall_partial_directory = self.temporary_path / "Overall_Partial_Result"
        overall_partial_directory.mkdir()
        (overall_partial_directory / "Microsoft Defender Metadata_Output.json").write_text(
            json.dumps({"overall_status": "partial", "overall_status_basis": "fixture limitation"}),
            encoding="utf-8",
        )
        (overall_partial_directory / "microsoft_defender_metadata_Hash & Timestamp Report.json").write_text(
            json.dumps({"collection_status": "failed", "error": "integrity report warning"}),
            encoding="utf-8",
        )
        overall_partial = adapter.interpret_result(
            self.registry.by_id["A93"],
            ArtifactDestination(overall_partial_directory),
            2,
            "",
            "",
        )
        self.assertEqual(overall_partial.status, "partial")

        for artifact_id, filename in (
            ("A14", "Browser Cookies Metadata.json"),
            ("A28", "RDP History from Events and Server Context_Output.json"),
            ("A84", "bits_transfer_jobs.json"),
            ("A87", "audit_event_log_configuration.json"),
            ("A93", "Microsoft Defender Metadata_Output.json"),
        ):
            directory = self.temporary_path / f"{artifact_id}_summary_Result"
            directory.mkdir()
            (directory / filename).write_text(
                json.dumps({"collection_status": "partial", "status_basis": "fixture limitation"}),
                encoding="utf-8",
            )
            classified = adapter.interpret_result(
                self.registry.by_id[artifact_id],
                ArtifactDestination(directory),
                1,
                "",
                "",
            )
            self.assertEqual(classified.status, "partial", artifact_id)

        missing_image_directory = self.temporary_path / "RAM_Missing_Result"
        missing_image_directory.mkdir()
        (missing_image_directory / "RAM_collection_fixture.json").write_text(
            json.dumps(
                {
                    "artifact_id": "A01",
                    "status": "success",
                    "output": {
                        "image_path": str(missing_image_directory / "missing.raw"),
                        "format": "raw",
                    },
                    "tool_exit_code": 0,
                }
            ),
            encoding="utf-8",
        )
        missing_image = adapter.interpret_result(
            self.registry.by_id["A01"],
            ArtifactDestination(missing_image_directory),
            0,
            "",
            "",
        )
        self.assertEqual(missing_image.status, "output_validation_failed")
        self.assertIn("RAM image could not be found", missing_image.reason)

        cancelled = adapter.interpret_result(
            self.registry.by_id["A01"],
            ArtifactDestination(missing_image_directory),
            1223,
            "",
            "",
        )
        self.assertEqual(cancelled.status, "cancelled")
        self.assertIn("UAC approval was cancelled", cancelled.reason)

    def test_a01_success_requires_declared_nonempty_raw_image(self) -> None:
        destination = self.temporary_path / "RAM_Result"
        destination.mkdir()
        image = destination / "A01_memory_fixture.raw"
        image.write_bytes(b"fixture raw image")
        (destination / "RAM_collection_fixture.json").write_text(
            json.dumps(
                {
                    "artifact_id": "A01",
                    "status": "success",
                    "output": {"image_path": str(image), "format": "raw"},
                    "tool_exit_code": 0,
                }
            ),
            encoding="utf-8",
        )
        result = GuiCollectorAdapter(
            PROJECT_ROOT,
            python_executable=sys.executable,
        ).interpret_result(
            self.registry.by_id["A01"],
            ArtifactDestination(destination),
            0,
            "",
            "",
        )
        self.assertEqual(result.status, "succeeded")

    def test_elevated_relay_runs_only_a_harmless_fixture_with_unicode_paths(self) -> None:
        project_root = self.temporary_path / "relay project Ω"
        entrypoint = project_root / "Artifacts Collectors" / "A-test" / "collector.py"
        entrypoint.parent.mkdir(parents=True)
        entrypoint.write_text(
            "import os\n"
            "import sys\n"
            "from pathlib import Path\n"
            "output = Path(os.environ['CUSTOS_OUTPUT_DIR'])\n"
            "output.mkdir(parents=True, exist_ok=True)\n"
            "(output / 'stdin.txt').write_text(sys.stdin.read(), encoding='utf-8')\n"
            "(output / 'started.txt').write_text(\n"
            "    os.environ['CUSTOS_COLLECTOR_STARTED_AT_UTC'], encoding='utf-8'\n"
            ")\n"
            "print('fixture stdout')\n"
            "print('fixture stderr', file=sys.stderr)\n",
            encoding="utf-8",
        )
        output_directory = self.temporary_path / "Evidence Ω with spaces" / "RAM_Result"
        control_directory = create_control_directory()
        request = {
            "executable": sys.executable,
            "arguments": [str(entrypoint), "--fixture-argument"],
            "working_directory": str(project_root),
            "environment_overrides": {"CUSTOS_OUTPUT_DIR": str(output_directory)},
            "stdin_payload": "Y\n",
        }
        try:
            with patch("GUI.services.elevated_collector.is_windows_administrator", return_value=True):
                exit_code = _run_collector(request, control_directory)
            self.assertEqual(exit_code, 0)
            self.assertEqual((output_directory / "stdin.txt").read_text(encoding="utf-8"), "Y\n")
            self.assertRegex(
                (output_directory / "started.txt").read_text(encoding="utf-8"),
                r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$",
            )
            self.assertIn(b"fixture stdout", (control_directory / "stdout.bin").read_bytes())
            self.assertIn(b"fixture stderr", (control_directory / "stderr.bin").read_bytes())
        finally:
            cleanup_control_directory(control_directory)

    def test_elevated_relay_cancellation_before_start_does_not_run_collector(self) -> None:
        project_root = self.temporary_path / "cancel project"
        entrypoint = project_root / "collector.py"
        entrypoint.parent.mkdir(parents=True)
        entrypoint.write_text("raise SystemExit('must not run')\n", encoding="utf-8")
        output_directory = self.temporary_path / "must not exist"
        control_directory = create_control_directory()
        request = {
            "executable": sys.executable,
            "arguments": [str(entrypoint)],
            "working_directory": str(project_root),
            "environment_overrides": {"CUSTOS_OUTPUT_DIR": str(output_directory)},
            "stdin_payload": None,
        }
        try:
            request_cancellation(control_directory)
            with patch("GUI.services.elevated_collector.is_windows_administrator", return_value=True):
                exit_code = _run_collector(request, control_directory)
            self.assertEqual(exit_code, 130)
            self.assertFalse(output_directory.exists())
        finally:
            cleanup_control_directory(control_directory)

    def test_stub_collector_receives_exact_environment_output_directory(self) -> None:
        project_root = self.temporary_path / "stub project Ω"
        entrypoint = project_root / "collector" / "collector.py"
        entrypoint.parent.mkdir(parents=True)
        entrypoint.write_text(
            "import os\n"
            "from pathlib import Path\n"
            "output = Path(os.environ['CUSTOS_OUTPUT_DIR'])\n"
            "output.mkdir(parents=True, exist_ok=True)\n"
            "(output / 'marker.txt').write_text('delivered', encoding='utf-8')\n",
            encoding="utf-8",
        )
        artifact = Artifact(
            artifact_id="TST",
            name="Stub Collector",
            directory="collector",
            entrypoint="collector.py",
            launcher="launch.bat",
            output={
                "interface": "environment",
                "variable": "CUSTOS_OUTPUT_DIR",
                "kind": "directory",
            },
            prerequisites=(),
            readiness_status="ready",
            readiness_reason="",
            blockers=(),
            enabled=True,
        )
        output_directory = self.temporary_path / "Selected Parent" / "Stub_Result"
        destination = ArtifactDestination(output_directory)
        adapter = GuiCollectorAdapter(project_root, python_executable=sys.executable)
        invocation = adapter.build_invocation(artifact, destination)
        environment = os.environ.copy()
        environment.update(invocation.environment)
        completed = subprocess.run(
            [invocation.executable, *invocation.arguments],
            cwd=invocation.working_directory,
            env=environment,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            (output_directory / "marker.txt").read_text(encoding="utf-8"),
            "delivered",
        )

    def test_legacy_case_requires_confirmation_without_moving_old_data(self) -> None:
        storage_parent = self.temporary_path / "legacy"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Legacy", "IR-003", "Examiner", "", storage_parent)
        previous_path = case.storage_path
        plan = self.acquisition.build_plan("Custom", {"A02"})
        layout = build_run_layout(storage_parent, case, plan, self.registry)
        self.assertTrue(layout.requires_storage_confirmation)
        self.assertNotEqual(layout.case_root, previous_path)

        run_store = GuiRunStore(self.database, self.audit, self.registry)
        with self.assertRaisesRegex(ServiceError, "has not been confirmed"):
            run_store.create_run(case, plan, layout, storage_confirmed=False)
        run_store.create_run(case, plan, layout, storage_confirmed=True)
        self.assertTrue(previous_path.is_dir())
        self.assertTrue((layout.run_path / "A02 - Running Processes").is_dir())


class StorageAndAuditTests(ServiceTestCase):
    def test_case_metadata_is_persisted_and_audited(self) -> None:
        storage_parent = self.temporary_path / "cases"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("Incident", "IR-001", "Examiner", "", storage_parent)
        self.assertTrue((case.storage_path / "runs").is_dir())
        self.assertEqual(cases.get(case.case_id).name, "Incident")
        self.assertEqual(self.audit.query()[0]["action"], "case.created")

        closed = cases.set_closed(case.case_id, True)
        self.assertEqual(closed.status, "closed")
        with self.assertRaisesRegex(ServiceError, "Closed cases"):
            cases.edit(case.case_id, "Changed", "IR-001", "Examiner", "")
        self.assertEqual(cases.set_closed(case.case_id, False).status, "open")

    def test_audit_events_are_append_only(self) -> None:
        self.audit.record("test.event", details={"value": 1})
        with self.database.connect() as connection:
            event_id = connection.execute("SELECT event_id FROM audit_events").fetchone()["event_id"]
        with self.assertRaises(sqlite3.IntegrityError):
            with self.database.transaction() as connection:
                connection.execute("UPDATE audit_events SET action='changed' WHERE event_id=?", (event_id,))
        with self.assertRaises(sqlite3.IntegrityError):
            with self.database.transaction() as connection:
                connection.execute("DELETE FROM audit_events WHERE event_id=?", (event_id,))
        self.assertEqual(self.audit.query()[0]["action"], "test.event")

    def test_preferences_validate_and_round_trip(self) -> None:
        preferences = PreferenceService(self.database)
        self.assertEqual(preferences.get("theme"), "dark")
        self.assertIs(preferences.get("storage_parent_migrated"), False)
        preferences.set("theme", "light")
        self.assertEqual(preferences.get("theme"), "light")
        preferences.set("theme", "graphite")
        preferences.set("preserve_prerequisites", True)
        preferences.set("resource_interval", 1)
        preferences.set("storage_parent_migrated", True)
        self.assertEqual(preferences.get("theme"), "graphite")
        self.assertEqual(PreferenceService(self.database).get("theme"), "graphite")
        self.assertIs(preferences.get("preserve_prerequisites"), True)
        self.assertIs(preferences.get("storage_parent_migrated"), True)
        self.assertEqual(preferences.get("resource_interval"), 1)
        with self.assertRaisesRegex(ServiceError, "Theme must"):
            preferences.set("theme", "blue")
        with self.assertRaisesRegex(ServiceError, "between 1 and 60"):
            preferences.set("resource_interval", 0)


class OutputDiscoveryTests(ServiceTestCase):
    def test_selected_prerequisite_mirror_is_listed_once_and_unverified_copy_is_not_hidden(self) -> None:
        from GUI.services.prerequisite_publication import (
            publish_verified_prerequisite_copy,
        )

        run_path = self.temporary_path / "RUN-prerequisite-mirror"
        source = run_path / "Prerequisite Artifact Result" / "A08 - Registry Hives"
        destination = run_path / f"A08 - {self.registry.by_id['A08'].name}"
        hive = source / "Registry Hives_Files" / "SYSTEM"
        hive.parent.mkdir(parents=True)
        hive.write_bytes(b"verified hive bytes")
        (source / "A08_registry_hives_manifest.json").write_text(
            '{"records":[]}', encoding="utf-8"
        )
        run_path.mkdir(exist_ok=True)
        (run_path / "run.json").write_text(
            json.dumps({
                "selected_artifacts": [
                    {"artifact_id": "A08", "artifact_name": "Registry Hives"}
                ]
            }),
            encoding="utf-8",
        )
        publish_verified_prerequisite_copy(source, destination, "A08")

        service = OutputDiscoveryService(self.database, self.registry)
        files = service.list_files(run_path)
        self.assertEqual(
            {item.path for item in files},
            {
                (destination / "Registry Hives_Files" / "SYSTEM").resolve(),
                (destination / "A08_registry_hives_manifest.json").resolve(),
            },
        )

        copied_hive = destination / "Registry Hives_Files" / "SYSTEM"
        copied_hive.write_bytes(b"tampered hive bytes")
        files_after_change = service.list_files(run_path)
        self.assertIn(hive.resolve(), {item.path for item in files_after_change})
        self.assertIn(copied_hive.resolve(), {item.path for item in files_after_change})

    def test_lists_direct_run_outputs_without_treating_manifest_as_evidence(self) -> None:
        run_path = self.temporary_path / "Collected Artifacts" / "CASE-1" / "acquisitions" / "RUN-1"
        result_directory = run_path / "Running Processes_Result"
        result_directory.mkdir(parents=True)
        (run_path / "run.json").write_text("{}", encoding="utf-8")
        evidence = result_directory / "A02_processes.json"
        evidence.write_text("{}", encoding="utf-8")

        files = OutputDiscoveryService(self.database, self.registry).list_files(run_path)
        self.assertEqual([item.path for item in files], [evidence.resolve()])

    def test_maps_new_artifact_folders_and_keeps_legacy_result_folder_support(self) -> None:
        run_path = self.temporary_path / "RUN-output-folder-compatibility"
        new_folder = run_path / "A02 - Running Processes"
        legacy_folder = run_path / "Running Processes_Result"
        new_folder.mkdir(parents=True)
        legacy_folder.mkdir()
        new_file = new_folder / "Running Processes - Inventory.json"
        legacy_file = legacy_folder / "A02_running_processes_inventory.json"
        new_file.write_text("{}", encoding="utf-8")
        legacy_file.write_text("{}", encoding="utf-8")

        files = OutputDiscoveryService(self.database, self.registry).list_files(run_path)

        self.assertEqual(
            {item.path for item in files},
            {new_file.resolve(), legacy_file.resolve()},
        )
        self.assertEqual({item.artifact_id for item in files}, {"A02"})
        self.assertEqual(
            {item.artifact_name for item in files},
            {"Running Processes"},
        )

    def test_missing_and_inaccessible_output_entries_do_not_hide_available_files(self) -> None:
        service = OutputDiscoveryService(self.database, self.registry)
        missing_run = self.temporary_path / "historical" / "RUN-missing"
        missing = service.list_files(missing_run)
        self.assertEqual(len(missing), 1)
        self.assertEqual(missing[0].status, "unavailable")
        self.assertTrue(missing[0].is_directory)
        self.assertIn(missing_run.name, missing[0].error_text)
        self.assertIn("WinError 3", missing[0].error_text)

        run_path = self.temporary_path / "RUN-with-inaccessible-entry"
        run_path.mkdir()
        available = run_path / "available.json"
        available.write_text("{}", encoding="utf-8")
        inaccessible = run_path / "Scheduled Tasks_Result" / "MicrosoftEdgeUpdateTaskMachineCore"

        def walk_with_inaccessible_entry(root, *, followlinks, onerror):
            onerror(PermissionError(13, "Access is denied", str(inaccessible)))
            yield str(root), [], [available.name]

        with patch("GUI.services.outputs.os.walk", side_effect=walk_with_inaccessible_entry):
            files = service.list_files(run_path)

        self.assertEqual({item.path.name for item in files}, {available.name, inaccessible.name})
        unavailable = next(item for item in files if item.status == "unavailable")
        self.assertTrue(unavailable.is_directory)
        self.assertIn("Access is denied", unavailable.error_text)
        self.assertEqual(next(item for item in files if item.path == available.resolve()).status, None)

    def test_long_output_paths_are_discovered_sized_and_previewed(self) -> None:
        run_path = self.temporary_path / "RUN-long-output-path"
        run_path.mkdir()
        nested_directory = (
            run_path
            / "A02 - Running Processes"
            / f"nested-{'x' * 110}"
            / f"segment-{'y' * 110}"
        )
        evidence = nested_directory / "process_inventory.json"
        payload = '{"result":"available"}'
        io_path = os.path.abspath(str(evidence))
        if os.name == "nt":
            io_path = "\\\\?\\" + io_path
        try:
            os.makedirs(os.path.dirname(io_path), exist_ok=True)
            with open(io_path, "w", encoding="utf-8") as handle:
                handle.write(payload)

            self.assertGreater(len(str(evidence)), 260)
            service = OutputDiscoveryService(self.database, self.registry)
            files = service.list_files(run_path)

            self.assertEqual(len(files), 1)
            self.assertEqual(files[0].artifact_id, "A02")
            self.assertEqual(files[0].size, len(payload.encode("utf-8")))
            self.assertIsNone(files[0].status)
            self.assertFalse(str(files[0].path).startswith("\\\\?\\"))
            preview, truncated = service.preview_bounded(run_path, files[0].path)
            self.assertEqual(preview, payload)
            self.assertFalse(truncated)
        finally:
            cleanup_path = os.path.abspath(str(run_path))
            if os.name == "nt":
                cleanup_path = "\\\\?\\" + cleanup_path
            shutil.rmtree(cleanup_path)

    def test_raw_ram_evidence_is_listed_by_metadata_and_correlated_to_job_status(self) -> None:
        storage_parent = self.temporary_path / "Evidence Ω"
        storage_parent.mkdir()
        cases = CaseService(self.database, self.audit)
        case = cases.create("RAM fixture", "IR-RAW", "Examiner", "", storage_parent)
        case = finalize_new_case_layout(
            case, storage_parent, self.database, self.audit, cases
        )
        plan = self.acquisition.build_plan("Custom", {"A01"})
        layout = build_run_layout(storage_parent, case, plan, self.registry)
        run_store = GuiRunStore(self.database, self.audit, self.registry)
        run_path = run_store.create_run(case, plan, layout, storage_confirmed=False)
        image = layout.destinations["A01"].directory / "A01_memory_fixture.raw"
        image.write_bytes(b"\x00" * (2 * 1024 * 1024))
        run_store.finish_job(layout.run_id, "A01", "succeeded", 0, "")

        service = OutputDiscoveryService(self.database, self.registry)
        files = service.list_files(run_path, run_id=layout.run_id)
        self.assertEqual([item.path for item in files], [image.resolve()])
        self.assertEqual(files[0].size, 2 * 1024 * 1024)
        self.assertIsNotNone(files[0].created_at)
        self.assertEqual(files[0].artifact_id, "A01")
        self.assertEqual(files[0].status, "succeeded")
        self.assertIn("RAM image (raw)", files[0].display_label)
        with self.assertRaisesRegex(ServiceError, "Preview is not supported"):
            service.preview_bounded(run_path, image)

    def test_preview_is_bounded_and_rejects_outside_or_unsupported_files(self) -> None:
        run_path = self.temporary_path / "case" / "runs" / "run"
        artifact_directory = run_path / "artifacts" / "A01"
        artifact_directory.mkdir(parents=True)
        large_file = artifact_directory / "large.json"
        large_file.write_bytes(b"x" * (OutputDiscoveryService.PREVIEW_LIMIT + 10))
        service = OutputDiscoveryService(self.database, self.registry)

        text, truncated = service.preview_bounded(run_path, large_file)
        self.assertTrue(truncated)
        self.assertTrue(text.startswith("x" * OutputDiscoveryService.PREVIEW_LIMIT))
        self.assertTrue(text.endswith("[Preview truncated at 128 KiB.]"))

        unsupported = artifact_directory / "image.png"
        unsupported.write_bytes(b"not previewable")
        with self.assertRaisesRegex(ServiceError, "Preview is not supported"):
            service.preview_bounded(run_path, unsupported)

        outside = self.temporary_path / "outside.json"
        outside.write_text(json.dumps({"outside": True}), encoding="utf-8")
        with self.assertRaisesRegex(ServiceError, "outside"):
            service.preview_bounded(run_path, outside)


if __name__ == "__main__":
    unittest.main()
