from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPoint, QProcess, QTimer, Qt
from PySide6.QtGui import QFont, QPalette, QTextCursor
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QLabel,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QStackedLayout,
    QWidget,
)

from GUI.services.acquisition import AcquisitionService, ProcessInvocation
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
    CollectionResult,
    build_run_layout,
    finalize_new_case_layout,
)
from GUI.services.outputs import OutputDiscoveryService
from GUI.services.case_details import load_case_details
from GUI.services.readiness import ReadinessService
from GUI.ui.design_tokens import DARK, GRAPHITE, LIGHT, color_for, stylesheet
from GUI.ui.case_details_dialog import CaseDetailsDialog
from GUI.ui.components import StatusPill, _graph_timestamp
from GUI.ui.help_dialogs import CustosUseGuideDialog, PrerequisitePolicyDialog
from GUI.ui.main_window import AcquisitionPlanDialog, MainWindow
from GUI.ui.prerequisite_dialog import PrerequisiteReviewDialog


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = PROJECT_ROOT / "GUI" / "integrations" / "registry" / "artifacts.yaml"


class MenuActionFixture:
    def __init__(self, text: str) -> None:
        self._text = text
        self._data = None
        self.checked = False

    def text(self) -> str:
        return self._text

    def setCheckable(self, _checkable: bool) -> None:
        pass

    def setChecked(self, checked: bool) -> None:
        self.checked = checked

    def setData(self, data) -> None:
        self._data = data

    def data(self):
        return self._data


class MenuFixture:
    selected: str | None = None
    last_instance = None
    last_position = None

    def __init__(self, *_args) -> None:
        self._actions: list[MenuActionFixture] = []
        type(self).last_instance = self

    def setObjectName(self, _name: str) -> None:
        pass

    def addAction(self, *args) -> MenuActionFixture:
        action = MenuActionFixture(str(args[-1]))
        self._actions.append(action)
        return action

    def actions(self) -> list[MenuActionFixture]:
        return self._actions

    def exec(self, *_args):
        type(self).last_position = _args[0] if _args else None
        return next(
            (
                action
                for action in self._actions
                if action.data() == type(self).selected or action.text() == type(self).selected
            ),
            None,
        )


class MainWindowSmokeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])

    def test_acquisition_plan_dialog_is_bounded_scrollable_and_cancellable(self) -> None:
        screen = self.application.primaryScreen()
        self.assertIsNotNone(screen)
        available = screen.availableGeometry()
        parent = QWidget()
        parent.resize(900, 600)
        parent.move(available.center() - parent.rect().center())
        parent.show()
        self.addCleanup(parent.close)

        registry = ArtifactRegistry.load(REGISTRY_PATH)
        standard_artifacts = [
            f"{artifact.artifact_id} — {artifact.name}"
            for artifact in registry.artifacts
        ]
        destination = r"C:\Cases\Unicode Ω\A very long evidence destination " + ("segment " * 25)
        details = "\n".join(
            ["Profile: Standard", "Selected artifacts: 50", "Scheduled (50):"]
            + [f"  • {artifact}" for artifact in standard_artifacts]
            + [f"Destination: {destination}"]
            + ["Warnings:", "  • Fixture warning", "Blocked / not scheduled:", "  • A12: Fixture blocker"]
        )
        dialog = AcquisitionPlanDialog(
            parent,
            "Start acquisition",
            "50 selected · 2 required prerequisite jobs · 52 total collector jobs",
            details,
            confirmation=True,
        )
        self.assertTrue(dialog.details_text.isReadOnly())
        rendered_details = dialog.details_text.toPlainText()
        self.assertIn("50 selected · 2 required prerequisite jobs · 52 total collector jobs", rendered_details)
        self.assertIn("Profile: Standard", rendered_details)
        self.assertIn(destination, rendered_details)
        self.assertEqual(
            dialog.details_text.horizontalScrollBarPolicy(),
            Qt.ScrollBarPolicy.ScrollBarAlwaysOff,
        )
        dialog.details_text.selectAll()
        dialog.details_text.copy()
        self.assertEqual(QApplication.clipboard().text(), rendered_details)
        dialog.show()
        self.application.processEvents()
        geometry = dialog.frameGeometry()
        self.assertLessEqual(geometry.width(), 700)
        self.assertLessEqual(geometry.height(), 500)
        self.assertGreaterEqual(geometry.left(), available.left())
        self.assertGreaterEqual(geometry.top(), available.top())
        self.assertLessEqual(geometry.right(), available.right())
        self.assertLessEqual(geometry.bottom(), available.bottom())
        self.assertGreater(dialog.details_text.verticalScrollBar().maximum(), 0)
        self.assertTrue(dialog.button_box.button(QDialogButtonBox.StandardButton.Yes).isVisible())
        self.assertTrue(dialog.button_box.button(QDialogButtonBox.StandardButton.No).isVisible())
        self.assertEqual(
            dialog.button_box.button(QDialogButtonBox.StandardButton.No).isDefault(),
            True,
        )
        dialog.details_text.verticalScrollBar().setValue(
            dialog.details_text.verticalScrollBar().maximum()
        )
        self.assertEqual(
            dialog.details_text.verticalScrollBar().value(),
            dialog.details_text.verticalScrollBar().maximum(),
        )
        dialog.resize(600, 400)
        self.application.processEvents()
        self.assertTrue(dialog.button_box.button(QDialogButtonBox.StandardButton.Yes).isVisible())
        self.assertTrue(dialog.button_box.button(QDialogButtonBox.StandardButton.No).isVisible())
        dialog.move(available.right() - 10, available.bottom() - 10)
        self.application.processEvents()
        geometry = dialog.frameGeometry()
        self.assertGreaterEqual(geometry.left(), available.left())
        self.assertGreaterEqual(geometry.top(), available.top())
        self.assertLessEqual(geometry.right(), available.right())
        self.assertLessEqual(geometry.bottom(), available.bottom())
        dialog.button_box.button(QDialogButtonBox.StandardButton.No).click()
        self.assertEqual(dialog.result(), QDialog.DialogCode.Rejected)

        close_dialog = AcquisitionPlanDialog(
            parent,
            "Start acquisition",
            "1 selected · 0 required prerequisite jobs · 1 total collector job",
            "Profile: Custom\nScheduled: A02",
            confirmation=True,
        )
        close_dialog.show()
        self.application.processEvents()
        close_dialog.close()
        self.assertEqual(close_dialog.result(), QDialog.DialogCode.Rejected)

        quick_artifacts = [
            f"{artifact_id} — {registry.by_id[artifact_id].name}"
            for artifact_id in registry.quick_ids
        ]
        quick_details = "\n".join(
            ["Profile: Quick", "Selected artifacts: 12", "Scheduled (12):"]
            + [f"  • {artifact}" for artifact in quick_artifacts]
        )
        quick_dialog = AcquisitionPlanDialog(
            parent,
            "Start acquisition",
            "12 selected · 0 required prerequisite jobs · 12 total collector jobs",
            quick_details,
            confirmation=True,
        )
        quick_rendered = quick_dialog.details_text.toPlainText()
        self.assertIn("Profile: Quick", quick_rendered)
        self.assertIn("A40 — Local Users", quick_rendered)
        self.assertIn("12 selected", quick_rendered)
        quick_dialog.show()
        self.application.processEvents()
        self.assertTrue(quick_dialog.button_box.button(QDialogButtonBox.StandardButton.Yes).isVisible())
        self.assertTrue(quick_dialog.button_box.button(QDialogButtonBox.StandardButton.No).isVisible())
        quick_dialog.close()

        escape_dialog = AcquisitionPlanDialog(
            parent,
            "Start acquisition",
            "1 selected · 0 required prerequisite jobs · 1 total collector job",
            f"Profile: Custom\nScheduled: A02 — {registry.by_id['A02'].name}",
            confirmation=True,
        )
        QTimer.singleShot(0, lambda: QTest.keyClick(escape_dialog, Qt.Key.Key_Escape))
        self.assertEqual(escape_dialog.exec(), QDialog.DialogCode.Rejected)

        short_dialog = AcquisitionPlanDialog(
            parent,
            "Acquisition plan",
            "1 selected · 0 required prerequisite jobs · 1 total collector job",
            "Profile: Custom\nScheduled: A02",
            confirmation=False,
        )
        short_dialog.show()
        self.application.processEvents()
        self.assertTrue(short_dialog.button_box.button(QDialogButtonBox.StandardButton.Ok).isVisible())
        short_dialog.close()

    def test_prerequisite_confirmation_runs_fixture_process_and_reuses_reserved_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            local_app_data = temporary_path / "local"
            storage_parent = temporary_path / "Ω x"
            storage_parent.mkdir()
            app_data = local_app_data / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage_parent))
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                preferences,
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            try:
                case = window.case_service.create(
                    "P",
                    "R",
                    "E",
                    "",
                    storage_parent,
                )
                case = finalize_new_case_layout(
                    case,
                    storage_parent,
                    database,
                    audit,
                    window.case_service,
                )
                window._set_active_case(case)
                window.profile_combo.setCurrentText("Custom")
                window.acquisition.profiles.clear_custom()
                window.acquisition.profiles.set_custom("A12", True)
                window._profile_changed("Custom")

                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()

                layout = window._pending_prerequisite_layout
                self.assertIsNotNone(layout)
                expected_destination = layout.prerequisite_destinations["A08"].directory
                fixture_script = temporary_path / "fixture_a08.py"
                fixture_script.write_text(
                    "import os\n"
                    "from pathlib import Path\n"
                    "output = Path(os.environ['CUSTOS_OUTPUT_DIR'])\n"
                    "hive = output / 'Registry Hives_Files' / 'SYSTEM'\n"
                    "hive.parent.mkdir(parents=True, exist_ok=True)\n"
                    "hive.write_bytes(b'controlled SYSTEM hive fixture')\n"
                    "Path(os.environ['CUSTOS_PREREQUISITE_CONTEXT_FILE']).write_text('fixture context', encoding='utf-8')\n"
                    "print('fixture prerequisite finished')\n",
                    encoding="utf-8",
                )
                selected_script = temporary_path / "fixture_selected.py"
                selected_script.write_text(
                    "import os\n"
                    "import time\n"
                    "from pathlib import Path\n"
                    "output = Path(os.environ['CUSTOS_OUTPUT_DIR'])\n"
                    "output.mkdir(parents=True, exist_ok=True)\n"
                    "(output / 'fixture_selected.txt').write_text('selected artifact fixture', encoding='utf-8')\n"
                    "print('fixture selected artifact finished')\n"
                    "time.sleep(0.5)\n",
                    encoding="utf-8",
                )
                launched_destinations: list[Path] = []
                launched_artifacts: list[str] = []

                def build_fixture_invocation(artifact, destination, **_kwargs):
                    launched_destinations.append(destination.directory)
                    launched_artifacts.append(artifact.artifact_id)
                    if artifact.artifact_id != "A08":
                        return ProcessInvocation(
                            str(Path(sys.executable).resolve()),
                            (str(selected_script),),
                            temporary_path,
                            {"CUSTOS_OUTPUT_DIR": str(destination.directory)},
                            None,
                        )
                    return ProcessInvocation(
                        str(Path(sys.executable).resolve()),
                        (str(fixture_script),),
                        temporary_path,
                        {
                            "CUSTOS_OUTPUT_DIR": str(destination.directory),
                            "CUSTOS_PREREQUISITE_CONTEXT_FILE": str(
                                destination.directory / "custos_prerequisite_context.json"
                            ),
                            "PYTHONUNBUFFERED": "1",
                        },
                        None,
                    )

                def validate_fixture(_prerequisite_id, output_directory, _dependent_id):
                    return {
                        "A08": output_directory,
                        "A08_CONTEXT": output_directory / "custos_prerequisite_context.json",
                        "A08_HIVE_SYSTEM": output_directory / "Registry Hives_Files" / "SYSTEM",
                    }

                original_exec = PrerequisiteReviewDialog.exec

                def accept_from_collect_button(dialog):
                    self.assertTrue(dialog.collect_button.isEnabled())
                    QTimer.singleShot(0, dialog.collect_button.click)
                    return original_exec(dialog)

                def fail_on_gui_error(error):
                    raise AssertionError(f"Unexpected prerequisite GUI error: {error}") from error

                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch.object(window, "_error", side_effect=fail_on_gui_error),
                    patch.object(
                        window.collector_adapter,
                        "build_invocation",
                        side_effect=build_fixture_invocation,
                    ),
                    patch.object(
                        window.collector_adapter,
                        "interpret_result",
                        return_value=CollectionResult("succeeded"),
                    ),
                    patch.object(
                        window,
                        "_validate_prerequisite_exports",
                        side_effect=validate_fixture,
                    ),
                    patch.object(
                        window,
                        "_show_prerequisite_completion_prompt",
                    ) as completion_prompt,
                    patch.object(
                        PrerequisiteReviewDialog,
                        "exec",
                        new=accept_from_collect_button,
                    ),
                ):
                    window.review_prerequisite_collection()
                    self.assertTrue(window.cancel_current_button.isEnabled())
                    self.assertTrue(window.cancel_run_button.isEnabled())
                    deadline = time.monotonic() + 15
                    while window._prerequisite_job_active and time.monotonic() < deadline:
                        self.application.processEvents()
                        QTest.qWait(20)

                self.assertFalse(window._prerequisite_job_active)
                self.assertFalse(window.cancel_current_button.isEnabled())
                self.assertFalse(window.cancel_run_button.isEnabled())
                completion_prompt.assert_called_once()
                self.assertEqual(launched_artifacts, ["A08"])
                window._prerequisite_completion_prompt_shown = False

                def click_start_prompt_button() -> None:
                    prompt = QApplication.activeModalWidget()
                    self.assertIsInstance(prompt, QMessageBox)
                    start_button = next(
                        button
                        for button in prompt.findChildren(QPushButton)
                        if button.text() == "Start Acquisition"
                    )
                    start_button.click()

                with patch.object(window, "start_acquisition") as start_acquisition:
                    QTimer.singleShot(0, click_start_prompt_button)
                    window._show_prerequisite_completion_prompt()
                    start_acquisition.assert_called_once()
                self.assertEqual(launched_destinations, [expected_destination])
                self.assertEqual(
                    expected_destination,
                    layout.run_path
                    / "Prerequisite Artifact Result"
                    / "A08 Registry Hives_Result",
                )
                hive = expected_destination / "Registry Hives_Files" / "SYSTEM"
                self.assertTrue(hive.is_file())
                self.assertIn("fixture prerequisite finished", window.run_stdout["A08"])
                self.assertEqual(window._prerequisite_results["A08"]["status"], "succeeded")
                self.assertIsNotNone(window._reviewed_plan)
                self.assertEqual(window._reviewed_plan.scheduled_ids, ("A12",))
                self.assertTrue(window.start_acquisition_button.isEnabled())
                self.assertEqual(
                    window.monitor_current_artifact.text(),
                    "Prerequisites collected",
                )
                self.assertIn("Start Acquisition", window.monitor_current_detail.text())
                self.assertFalse(window.cancel_current_button.isEnabled())
                self.assertFalse(window.cancel_run_button.isEnabled())
                prerequisite_metadata = json.loads(
                    (layout.run_path / "run.json").read_text(encoding="utf-8")
                )
                self.assertEqual(prerequisite_metadata["scheduled_jobs"], [])
                self.assertEqual(prerequisite_metadata["blocked"], [])
                self.assertEqual(window.monitor_table.rowCount(), 1)
                self.assertIn("A08", window.monitor_table.item(0, 0).text())
                with database.connect() as connection:
                    self.assertEqual(
                        connection.execute(
                            "SELECT COUNT(*) FROM run_jobs WHERE run_id=?",
                            (layout.run_id,),
                        ).fetchone()[0],
                        0,
                    )
                self.assertIsNotNone(window._reviewed_layout)
                selected_destination = window._reviewed_layout.destinations["A12"].directory
                self.assertFalse(selected_destination.exists())

                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch.object(window.collector_adapter, "preflight"),
                    patch.object(
                        window.collector_adapter,
                        "build_invocation",
                        side_effect=build_fixture_invocation,
                    ),
                    patch.object(
                        window.collector_adapter,
                        "interpret_result",
                        return_value=CollectionResult("succeeded"),
                    ),
                    patch.object(
                        window,
                        "_validate_prerequisite_exports",
                        side_effect=validate_fixture,
                    ),
                ):
                    window.start_acquisition()
                    self.assertEqual(launched_artifacts, ["A08", "A12"])
                    self.assertTrue(window.cancel_current_button.isEnabled())
                    self.assertTrue(window.cancel_run_button.isEnabled())
                    deadline = time.monotonic() + 15
                    while window.active_run_id is not None and time.monotonic() < deadline:
                        self.application.processEvents()
                        QTest.qWait(20)

                self.assertIsNone(window.active_run_id)
                self.assertEqual(
                    launched_destinations,
                    [expected_destination, selected_destination],
                )
                self.assertTrue((selected_destination / "fixture_selected.txt").is_file())
                self.assertIsNone(window.active_run_path)
                metadata = json.loads((layout.run_path / "run.json").read_text(encoding="utf-8"))
                self.assertEqual(
                    tuple(item["artifact_id"] for item in metadata["scheduled_jobs"]),
                    ("A12",),
                )
                self.assertEqual(metadata["scheduled_jobs"][0]["status"], "succeeded")
                with database.connect() as connection:
                    self.assertEqual(
                        connection.execute(
                            "SELECT status FROM run_jobs WHERE run_id=? AND artifact_id='A12'",
                            (layout.run_id,),
                        ).fetchone()[0],
                        "succeeded",
                    )
                prerequisite_job = next(
                    item
                    for item in metadata["required_prerequisite_jobs"]
                    if item["artifact_id"] == "A08"
                )
                self.assertEqual(prerequisite_job["status"], "succeeded")
                self.assertEqual(
                    prerequisite_job["dependent_input_paths"]["A12"]["A08_HIVE_SYSTEM"],
                    str(hive),
                )
                self.assertEqual(
                    metadata["scheduled_jobs"][0]["prerequisite_inputs"]["A08_HIVE_SYSTEM"],
                    str(hive),
                )
                discovered = window.output_discovery.list_files(
                    layout.run_path,
                    run_id=layout.run_id,
                )
                prerequisite_output = next(
                    item for item in discovered if item.path == hive.resolve()
                )
                self.assertEqual(prerequisite_output.artifact_id, "A08")
                self.assertEqual(prerequisite_output.status, "succeeded")
            finally:
                window.close()

    def test_monitor_cancel_buttons_cancel_current_job_and_entire_run(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage_parent))
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                preferences,
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            launched_artifacts: list[str] = []
            try:
                case = window.case_service.create(
                    "Cancellation fixture",
                    "CANCEL-001",
                    "GUI test",
                    "",
                    storage_parent,
                )
                case = finalize_new_case_layout(
                    case,
                    storage_parent,
                    database,
                    audit,
                    window.case_service,
                )
                window._set_active_case(case)
                plan = window.acquisition.build_plan("Custom", {"A02", "A03"})
                layout = build_run_layout(storage_parent, case, plan, registry)
                run_path = window.run_store.create_run(
                    case,
                    plan,
                    layout,
                    storage_confirmed=False,
                )
                window.active_run_id = layout.run_id
                window.active_run_path = run_path
                window._run_plan = plan
                window._run_destinations = dict(layout.destinations)
                window._monitor_run_id = layout.run_id
                window.run_queue = list(plan.scheduled_ids)
                window.run_cancelled = False
                window.run_store.mark_run_started(layout.run_id, run_path)
                window.navigate("monitor")

                def build_waiting_invocation(artifact, _destination, **_kwargs):
                    launched_artifacts.append(artifact.artifact_id)
                    return ProcessInvocation(
                        str(Path(sys.executable).resolve()),
                        ("-c", "import time; time.sleep(30)"),
                        temporary_path,
                        {},
                        None,
                    )

                with patch.object(
                    window.collector_adapter,
                    "build_invocation",
                    side_effect=build_waiting_invocation,
                ):
                    window._start_next_job()
                    first_process = window.current_process
                    self.assertIsNotNone(first_process)
                    if first_process is None:
                        self.fail("The first fixture collector did not start.")
                    deadline = time.monotonic() + 10
                    while (
                        first_process.state() != QProcess.ProcessState.Running
                        and time.monotonic() < deadline
                    ):
                        self.application.processEvents()
                        QTest.qWait(20)
                    self.assertEqual(
                        first_process.state(),
                        QProcess.ProcessState.Running,
                    )
                    self.assertTrue(window.cancel_current_button.isEnabled())
                    self.assertTrue(window.cancel_run_button.isEnabled())
                    window.cancel_current_button.click()

                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        self.application.processEvents()
                        current = window.current_process
                        if (
                            len(launched_artifacts) == 2
                            and current is not None
                            and current is not first_process
                            and current.state() == QProcess.ProcessState.Running
                        ):
                            break
                        QTest.qWait(20)
                    self.assertEqual(launched_artifacts, ["A02", "A03"])
                    second_process = window.current_process
                    self.assertIsNotNone(second_process)
                    self.assertIsNot(second_process, first_process)
                    if second_process is None:
                        self.fail("The second fixture collector did not start.")
                    self.assertTrue(window.cancel_current_button.isEnabled())
                    self.assertTrue(window.cancel_run_button.isEnabled())

                    window.cancel_run_button.click()
                    deadline = time.monotonic() + 10
                    while window.active_run_id is not None and time.monotonic() < deadline:
                        self.application.processEvents()
                        QTest.qWait(20)

                self.assertIsNone(window.active_run_id)
                with database.connect() as connection:
                    self.assertEqual(
                        tuple(
                            row["status"]
                            for row in connection.execute(
                                "SELECT status FROM run_jobs WHERE run_id=? ORDER BY sequence",
                                (layout.run_id,),
                            )
                        ),
                        ("cancelled", "cancelled"),
                    )
                    self.assertEqual(
                        connection.execute(
                            "SELECT status FROM runs WHERE run_id=?",
                            (layout.run_id,),
                        ).fetchone()[0],
                        "cancelled",
                    )
            finally:
                process = window.current_process
                if process is not None and process.state() != QProcess.ProcessState.NotRunning:
                    process.kill()
                    process.waitForFinished(3000)
                window.close()

    def test_window_builds_all_pages_and_mapped_actions(self) -> None:
        self.assertEqual(
            _graph_timestamp(datetime(2026, 1, 1, 19, 0, 0, tzinfo=timezone.utc)),
            "12:00:00 AM",
        )
        self.assertEqual(
            _graph_timestamp(datetime(2026, 1, 1, 7, 0, 0, tzinfo=timezone.utc)),
            "12:00:00 PM",
        )
        self.assertEqual(
            _graph_timestamp(datetime(2026, 1, 1, 8, 25, 40, tzinfo=timezone.utc)),
            "01:25:40 PM",
        )
        self.assertEqual(
            _graph_timestamp(datetime(2026, 1, 1, 18, 59, 59, tzinfo=timezone.utc)),
            "11:59:59 PM",
        )
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            os.environ["LOCALAPPDATA"] = str(temporary_path / "local")
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage_parent))
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                preferences,
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            try:
                self.assertEqual(window.stack.count(), 11)
                self.assertEqual(len(window.artifact_checks), 50)
                self.assertEqual(window.settings_theme_button.text(), "Choose theme")
                self.assertEqual(window.resource_interval.count(), 4)
                self.assertFalse(any(
                    button.text() == "Collection preferences"
                    for button in window.pages["settings"].findChildren(QPushButton)
                ))
                readiness_labels = [
                    widget.text() for widget in window.readiness_rows.findChildren(QLabel)
                ]
                self.assertIn("Operating system", readiness_labels)
                self.assertIn("Evidence storage", readiness_labels)
                self.assertNotIn("Prerequisite input routing", readiness_labels)
                self.assertNotIn("Validation scope", readiness_labels)
                self.assertIs(window.help_action_row.parentWidget().layout().itemAt(1).widget(),
                              window.help_action_row)
                about_labels = [
                    widget.text() for widget in window.pages["about"].findChildren(QLabel)
                ]
                self.assertIn("05", about_labels)
                self.assertNotIn("Project", about_labels)
                self.assertIs(window.collapse_button.parentWidget(), window.sidebar_footer)
                self.assertIs(window.nav_buttons["about"].parentWidget(), window.sidebar_footer)
                self.assertFalse(window.sidebar_footer.isVisible())
                self.assertIn("about", window.pages)
                window.show()
                window.navigate("acquisition")
                self.application.processEvents()
                summary = window.plan_summary
                self.assertEqual(
                    summary.sizePolicy().verticalPolicy(),
                    QSizePolicy.Policy.Expanding,
                )
                self.assertEqual(
                    summary.horizontalScrollBarPolicy(),
                    Qt.ScrollBarPolicy.ScrollBarAlwaysOff,
                )
                self.assertTrue(
                    summary.textInteractionFlags()
                    & Qt.TextInteractionFlag.TextSelectableByMouse
                )
                self.assertEqual(
                    window.acquisition_plan_panel.findChildren(QPlainTextEdit),
                    [summary],
                )
                self.assertEqual(
                    window.acquisition_plan_panel.findChildren(QScrollArea),
                    [],
                )
                self.assertEqual(summary.objectName(), "textPlanSummary")
                self.assertTrue(summary.isReadOnly())
                self.assertEqual(
                    window.acquisition_plan_panel.layout().itemAt(0).widget().text(),
                    "Acquisition Plan",
                )
                self.assertTrue(
                    window.acquisition_plan_panel.layout()
                    .itemAt(0)
                    .widget()
                    .font()
                    .bold()
                )
                self.assertEqual(
                    summary.lineWrapMode(),
                    QPlainTextEdit.LineWrapMode.WidgetWidth,
                )
                window.resize(960, 620)
                self.application.processEvents()
                window.profile_combo.setCurrentText("Custom")
                window.acquisition.profiles.clear_custom()
                window._profile_changed("Custom")
                self.application.processEvents()
                self.assertFalse(window.acquisition_plan_panel.isVisible())
                self.assertEqual(summary.toPlainText(), "Select artifacts and click Review Plan.")
                self.assertLess(summary.minimumHeight(), 120)
                for profile in ("Quick", "Standard", "Custom"):
                    window.profile_combo.setCurrentText(profile)
                    if profile == "Custom":
                        window.acquisition.profiles.set_custom("A06", True)
                        window._profile_changed("Custom")
                    self.application.processEvents()
                    self.assertIn(f"Profile: {profile}", summary.toPlainText())
                    self.assertIn(
                        f"Profile: {profile}\n\nSelected artifacts:",
                        summary.toPlainText(),
                    )

                long_path = r"C:\Cases\Unicode Ω\A very long evidence destination " + ("segment " * 60)
                long_summary = "\n".join(
                    [
                        "Profile: Custom",
                        "Selected artifacts: 2",
                        "Ready to run: 1",
                        "Prerequisite: A08 — Registry Hives",
                        "Action required: Collect and validate A08 before starting.",
                        f"Output: {long_path}",
                    ]
                )
                self.assertTrue(window.collect_prerequisite_button.isHidden())
                window.acquisition.profiles.set_custom("A10", True)
                window._profile_changed("Custom")
                summary.setPlainText(long_summary)
                window.acquisition_plan_panel.show()
                self.application.processEvents()
                self.assertEqual(summary.toPlainText(), long_summary)
                self.assertGreater(summary.verticalScrollBar().maximum(), 0)
                self.assertTrue(
                    summary.textInteractionFlags()
                    & Qt.TextInteractionFlag.TextSelectableByMouse
                )
                self.assertEqual(window.review_plan_button.text(), "Review plan")
                self.assertEqual(window.collect_prerequisite_button.text(), "Collect Prerequisite Artifacts")
                self.assertEqual(window.start_acquisition_button.text(), "Start Acquisition")
                self.assertTrue(window.review_plan_button.isVisible())
                self.assertTrue(window.collect_prerequisite_button.isVisible())
                self.assertTrue(window.start_acquisition_button.isVisible())
                self.assertFalse(window.prerequisite_status.isVisible())
                self.assertFalse(window.acquisition_start_reason.isVisible())
                select_all_y = window.select_all_button.mapTo(
                    window.pages["acquisition"],
                    window.select_all_button.rect().topLeft(),
                ).y()
                clear_y = window.clear_selection_button.mapTo(
                    window.pages["acquisition"],
                    window.clear_selection_button.rect().topLeft(),
                ).y()
                self.assertEqual(select_all_y, clear_y)
                review_y = window.review_plan_button.mapTo(
                    window.pages["acquisition"],
                    window.review_plan_button.rect().topLeft(),
                ).y()
                self.assertTrue(window.review_plan_button.isVisible())
                self.assertTrue(window.select_all_button.isVisible())
                self.assertTrue(window.clear_selection_button.isVisible())
                self.assertTrue(window.collect_prerequisite_button.isVisible())
                self.assertTrue(window.start_acquisition_button.isVisible())
                prerequisite_y = window.collect_prerequisite_button.mapTo(
                    window.acquisition_plan_panel,
                    window.collect_prerequisite_button.rect().topLeft(),
                ).y()
                start_y = window.start_acquisition_button.mapTo(
                    window.acquisition_plan_panel,
                    window.start_acquisition_button.rect().topLeft(),
                ).y()
                self.assertLess(review_y, prerequisite_y)
                self.assertLess(prerequisite_y, start_y)
                acquisition_scroll = window.pages["acquisition"].findChild(QScrollArea)
                self.assertIsNotNone(acquisition_scroll)
                for button in (
                    window.select_all_button,
                    window.clear_selection_button,
                    window.review_plan_button,
                    window.collect_prerequisite_button,
                    window.start_acquisition_button,
                ):
                    acquisition_scroll.ensureWidgetVisible(button, 4, 4)
                    self.application.processEvents()
                    top = button.mapTo(acquisition_scroll.viewport(), button.rect().topLeft())
                    bottom = button.mapTo(acquisition_scroll.viewport(), button.rect().bottomRight())
                    self.assertGreaterEqual(top.y(), 0)
                    self.assertLessEqual(bottom.y(), acquisition_scroll.viewport().height())
                for theme in ("Light", "Dark", "Ember Glass"):
                    window.theme_combo.setCurrentText(theme)
                    self.application.processEvents()
                    self.assertTrue(summary.isVisible())
                    self.assertEqual(summary.toPlainText(), long_summary)
                    self.assertGreater(summary.verticalScrollBar().maximum(), 0)
                window.theme_combo.setCurrentText("Dark")
                window.resize(800, 550)
                self.application.processEvents()
                for button in (
                    window.select_all_button,
                    window.clear_selection_button,
                    window.review_plan_button,
                    window.collect_prerequisite_button,
                    window.start_acquisition_button,
                ):
                    acquisition_scroll.ensureWidgetVisible(button, 4, 4)
                    self.application.processEvents()
                    top = button.mapTo(acquisition_scroll.viewport(), button.rect().topLeft())
                    bottom = button.mapTo(acquisition_scroll.viewport(), button.rect().bottomRight())
                    self.assertTrue(button.isVisible())
                    self.assertGreaterEqual(top.y(), 0)
                    self.assertLessEqual(bottom.y(), acquisition_scroll.viewport().height())
                self.assertEqual(
                    window.findChildren(QPushButton, "btnStartAcquisition"),
                    [window.start_acquisition_button],
                )
                summary.clear()
                self.application.processEvents()
                action_map = (PROJECT_ROOT / "GUI" / "README.md").read_text(encoding="utf-8")
                lines = action_map.splitlines()
                start = next(i for i, line in enumerate(lines) if line.strip() == "## UI action map")
                end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
                action_map = "\n".join(lines[start:end])
                documented_names = set(re.findall(r"`([^`]+)`", action_map))
                self.assertTrue(
                    {
                        "btnOpenCase",
                        "btnCustosUseGuide",
                        "textPlanSummary",
                        "btnReviewPlan",
                        "btnCollectPrerequisites",
                        "btnStartAcquisition",
                        "btnSettingsPrerequisitePolicy",
                    }.issubset(documented_names)
                )
                self.assertIsNone(window.findChild(QPushButton, "btnFullProfile"))
                self.assertEqual(set(window.profile_buttons), {"Quick", "Standard", "Custom"})
                window.profile_combo.setCurrentText("Quick")
                self.application.processEvents()
                self.assertEqual(
                    {
                        artifact_id
                        for artifact_id, checkbox in window.artifact_checks.items()
                        if checkbox.isChecked()
                    },
                    set(registry.quick_ids),
                )
                window.profile_combo.setCurrentText("Custom")
                self.assertTrue(all(checkbox.isEnabled() for checkbox in window.artifact_checks.values()))
                window.acquisition.profiles.set_custom("A08", True)
                window.acquisition.profiles.set_custom("A10", True)
                window._profile_changed("Custom")
                self.assertTrue(window.artifact_checks["A08"].isChecked())
                self.assertTrue(window.artifact_checks["A10"].isChecked())
                a10_row = next(
                    row
                    for row, artifact in enumerate(registry.artifacts)
                    if artifact.artifact_id == "A10"
                )
                self.assertTrue(window.artifact_table.cellWidget(a10_row, 3).wordWrap())
                self.assertIn(
                    "Required prerequisite A08 has not been collected and validated",
                    window.artifact_table.cellWidget(a10_row, 3).toolTip(),
                )

                window.profile_combo.setCurrentText("Quick")
                case = window.case_service.create(
                    "Fixture case",
                    "TEST-001",
                    "GUI test",
                    "Isolated GUI smoke-test record",
                    storage_parent,
                )
                window._set_active_case(case)
                window.refresh_recent_cases()
                recent_item = window.recent_cases.item(0, 0)
                self.assertEqual(
                    recent_item.data(Qt.ItemDataRole.UserRole),
                    case.case_id,
                )
                with patch("GUI.ui.main_window.CaseDetailsDialog") as recent_details:
                    recent_details.return_value.exec.return_value = QDialog.DialogCode.Rejected
                    window.recent_cases.itemDoubleClicked.emit(recent_item)
                recent_details.assert_called_once()
                self.assertFalse(window.start_acquisition_button.isEnabled())
                self.assertFalse(window.collect_prerequisite_button.isEnabled())
                window.profile_combo.setCurrentText("Custom")
                window.acquisition.profiles.clear_custom()
                window.acquisition.profiles.set_custom("A02", True)
                window._profile_changed("Custom")
                self.assertFalse(window.collect_prerequisite_button.isEnabled())
                window.acquisition.profiles.set_custom("A10", True)
                window._profile_changed("Custom")
                self.assertFalse(window.collect_prerequisite_button.isEnabled())
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()
                self.assertTrue(window.collect_prerequisite_button.isEnabled())
                self.assertIn("A08", window.prerequisite_status.text())
                self.assertEqual(
                    window.prerequisite_pulse.state(),
                    window.prerequisite_pulse.State.Running,
                )
                window.reduced_motion_check.setChecked(True)
                self.assertEqual(
                    window.prerequisite_pulse.state(),
                    window.prerequisite_pulse.State.Stopped,
                )
                window.reduced_motion_check.setChecked(False)

                with patch("GUI.ui.main_window.PrerequisiteReviewDialog") as review_dialog:
                    review_dialog.return_value.exec.return_value = QDialog.DialogCode.Rejected
                    window.review_prerequisite_collection()
                self.assertEqual(review_dialog.call_count, 1)
                prerequisite_details = review_dialog.call_args.args[1]
                self.assertIn("SELECTED DEPENDENTS", prerequisite_details)
                self.assertIn("A08 — Registry Hives", prerequisite_details)
                self.assertIn("Prerequisite Artifact Result", prerequisite_details)
                self.assertIn(str(window._pending_prerequisite_layout.run_path), prerequisite_details)
                self.assertFalse(window._prerequisite_job_active)
                cancel_dialog = PrerequisiteReviewDialog(
                    window,
                    prerequisite_details,
                    "The prerequisite jobs can run in the background.",
                    can_collect=True,
                )
                self.assertTrue(cancel_dialog.collect_button.isEnabled())
                cancel_dialog.cancel_button.click()
                self.assertEqual(cancel_dialog.result(), QDialog.DialogCode.Rejected)
                with database.connect() as connection:
                    self.assertEqual(
                        connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0],
                        0,
                    )

                snapshot = load_case_details(database, window.case_service, case.case_id)
                details_dialog = CaseDetailsDialog(window, snapshot)
                visible_case_details = "\n".join(
                    item.text() for item in details_dialog.findChildren(QLabel)
                )
                self.assertIn("Examiner entered in case metadata", visible_case_details)
                self.assertIn("GUI test", visible_case_details)
                self.assertEqual(details_dialog.run_count_label.text(), "Acquisition runs: 0")
                missing_output_dialog = CaseDetailsDialog(
                    window,
                    replace(snapshot, output_available=False),
                )
                missing_output_dialog._activate_case()
                self.assertEqual(missing_output_dialog.action, "close")
                self.assertIn("unavailable", missing_output_dialog.status_label.text())
                self.assertEqual(window.case_service.get(case.case_id).case_id, case.case_id)
                missing_output_dialog.close()
                long_case_path = r"C:\Cases\Unicode Ω\segment " * 8
                long_case_details = "\n".join(
                    f"Recorded path: {long_case_path}" for _ in range(60)
                )
                long_snapshot = replace(
                    snapshot,
                    case=replace(snapshot.case, description=long_case_details),
                )
                long_details_dialog = CaseDetailsDialog(window, long_snapshot)
                long_details_dialog.show()
                self.application.processEvents()
                self.assertGreater(
                    long_details_dialog.details_scroll.verticalScrollBar().maximum(), 0
                )
                self.assertEqual(
                    long_details_dialog.details_scroll.horizontalScrollBarPolicy(),
                    Qt.ScrollBarPolicy.ScrollBarAlwaysOff,
                )
                details_dialog.close()
                long_details_dialog.close()
                guide_dialog = CustosUseGuideDialog(window)
                policy_dialog = PrerequisitePolicyDialog(window)
                self.assertTrue(guide_dialog.content_text.isReadOnly())
                self.assertIn("Quick, Standard, and Custom", guide_dialog.content_text.toPlainText())
                self.assertIn("GUI supplies exact paths from the current reserved run", policy_dialog.content_text.toPlainText())
                with patch("GUI.ui.main_window.CustosUseGuideDialog") as guide_factory:
                    window.findChild(QPushButton, "btnCustosUseGuide").click()
                guide_factory.assert_called_once_with(window)
                guide_factory.return_value.exec.assert_called_once()
                with patch("GUI.ui.main_window.PrerequisitePolicyDialog") as policy_factory:
                    window.prerequisite_policy_button.click()
                policy_factory.assert_called_once_with(window)
                policy_factory.return_value.exec.assert_called_once()
                with patch("GUI.ui.main_window.PrerequisitePolicyDialog") as help_policy_factory:
                    window.findChild(QPushButton, "linkPrerequisitePolicy").click()
                help_policy_factory.assert_called_once_with(window)
                help_policy_factory.return_value.exec.assert_called_once()
                available = self.application.primaryScreen().availableGeometry()
                guide_dialog.show()
                self.application.processEvents()
                self.assertLessEqual(guide_dialog.frameGeometry().width(), available.width())
                self.assertLessEqual(guide_dialog.frameGeometry().height(), available.height())
                guide_dialog.search_edit.setText("Reviewing a plan")
                guide_dialog.find_next()
                self.assertIn("Found", guide_dialog.search_status.text())
                policy_dialog.show()
                self.application.processEvents()
                self.assertLessEqual(policy_dialog.frameGeometry().width(), available.width())
                self.assertLessEqual(policy_dialog.frameGeometry().height(), available.height())
                scroll_dialog = PrerequisiteReviewDialog(
                    window,
                    long_case_details,
                    "Prerequisite collection cannot start in this release.",
                )
                scroll_dialog.show()
                self.application.processEvents()
                self.assertGreater(scroll_dialog.details_text.verticalScrollBar().maximum(), 0)
                self.assertTrue(scroll_dialog.cancel_button.isVisible())
                self.assertLessEqual(scroll_dialog.frameGeometry().width(), available.width())
                self.assertLessEqual(scroll_dialog.frameGeometry().height(), available.height())
                scroll_dialog.close()
                guide_dialog.close()
                policy_dialog.close()
                window._set_active_case(None)

                def select_without_opening():
                    dialog = QApplication.activeModalWidget()
                    if dialog and dialog.objectName() == "caseSelectionDialog":
                        dialog.search_edit.setText(case.reference.casefold())
                        dialog.case_list.setCurrentRow(0)
                        dialog.reject()

                QTimer.singleShot(0, select_without_opening)
                window._open_case_selector()
                self.assertIsNone(window.active_case)

                def choose_case_from_dialog():
                    dialog = QApplication.activeModalWidget()
                    if dialog and dialog.objectName() == "caseSelectionDialog":
                        dialog.search_edit.setText(case.reference.casefold())
                        dialog.open_button.click()

                QTimer.singleShot(0, choose_case_from_dialog)
                window._open_case_selector()
                self.assertEqual(window.active_case.case_id, case.case_id)

                def cancel_case_dialog():
                    dialog = QApplication.activeModalWidget()
                    if dialog and dialog.objectName() == "caseSelectionDialog":
                        QTest.keyClick(dialog.search_edit, Qt.Key.Key_Escape)

                QTimer.singleShot(0, cancel_case_dialog)
                window._open_case_selector()
                self.assertEqual(window.active_case.case_id, case.case_id)
                window.profile_combo.setCurrentText("Quick")

                for profile, custom_ids, expected_selected in (
                    ("Custom", {"A02"}, 1),
                    ("Quick", None, 12),
                    ("Standard", None, 50),
                ):
                    plan = window.acquisition.build_plan(profile, custom_ids)
                    layout = build_run_layout(storage_parent, case, plan, registry)
                    details = window._plan_text(plan, layout)
                    self.assertIn(f"<b>Selected artifacts:</b> {expected_selected}", details)
                    self.assertIn("<h3>SELECTED ARTIFACTS</h3>", details)
                    self.assertIn("<h3>OUTPUT LOCATION</h3>", details)
                    plan_dialog = AcquisitionPlanDialog(
                        window,
                        "Start acquisition",
                        f"{expected_selected} selected · "
                        f"{len(set(plan.scheduled_ids) - set(plan.selected_ids))} required prerequisite jobs · "
                        f"{len(plan.scheduled_ids)} total collector jobs",
                        details
                        + "\n\nCollectors will run sequentially. Blocked artifacts will not be scheduled.",
                        confirmation=True,
                    )
                    rendered_plan = plan_dialog.details_text.toPlainText()
                    self.assertIn("Collectors will run sequentially.", rendered_plan)
                    if profile == "Standard":
                        self.assertIn("<span>(Blocked)</span>", details)
                    plan_dialog.close()
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()
                self.assertTrue(window.start_acquisition_button.isEnabled())

                window.acquisition.profiles.clear_custom()
                window.profile_combo.setCurrentText("Custom")
                window.artifact_checks["A02"].setChecked(True)
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()
                self.assertEqual(window._reviewed_plan.selected_ids, ("A02",))
                self.assertEqual(window._reviewed_plan.scheduled_ids, ("A02",))

                window.artifact_checks["A02"].setChecked(False)
                window.artifact_checks["A12"].setChecked(True)
                self.assertIsNone(window._reviewed_plan)
                self.assertEqual(window._current_plan().selected_ids, ("A12",))
                self.assertIn("A08", window._current_plan().blocked[0].reason)
                self.assertIn("validated", window._current_plan().blocked[0].reason)
                self.assertFalse(window.start_acquisition_button.isEnabled())

                window.profile_combo.setCurrentText("Quick")
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()
                self.assertTrue(window.start_acquisition_button.isEnabled())
                plan = window._current_plan()
                run_id, run_path = window.acquisition.create_run(case.case_id, plan, case.storage_path)
                window.acquisition.mark_run_started(run_id)
                window.acquisition.mark_job_started(run_id, plan.scheduled_ids[0])
                window.active_run_id = run_id
                window.active_run_path = run_path
                window.run_queue = list(plan.scheduled_ids[1:])
                window._monitor_run_id = run_id
                window.navigate("monitor")
                self.assertFalse(window.monitor_content.isHidden())
                self.assertEqual(window.monitor_table.rowCount(), 12)
                self.assertEqual(window.monitor_metrics["running"].value_label.text(), "1")
                self.assertEqual(window.monitor_metrics["queued"].value_label.text(), "11")
                self.assertTrue(window.cancel_run_button.isEnabled())

                window._sample_resources()
                # 90 seconds at V3.7's fastest 500 ms interval, including both endpoints.
                self.assertGreaterEqual(window._resource_samples["cpu"].maxlen, 181)
                self.assertEqual(len(window._resource_samples["cpu"]), 1)
                self.assertGreater(window.monitor_charts["cpu"].series.count(), 0)
                self.assertGreater(window.monitor_charts["disk"].series.count(), 0)

                window.catalogue_search.setText("A01")
                self.assertEqual(
                    sum(not window.catalogue_table.isRowHidden(row) for row in range(50)),
                    1,
                )
                window.catalogue_search.setText("A02")
                window.catalogue_table.setCurrentCell(1, 0)
                window._show_catalogue_details()
                self.assertEqual(window.catalogue_detail_status.text(), "Unchecked")
                artifact_description = window.catalogue_detail_description.toPlainText()
                self.assertIn("What it collects", artifact_description)
                self.assertIn("Windows Toolhelp", artifact_description)
                self.assertIn("system threads", artifact_description)
                self.assertNotIn("primary_kind", artifact_description)
                self.assertLessEqual(window.catalogue_detail_description.height(), 160)
                for heading in ("What it collects", "Source", "Output", "Requirements"):
                    cursor = window.catalogue_detail_description.document().find(heading)
                    self.assertFalse(cursor.isNull())
                    self.assertEqual(cursor.charFormat().fontWeight(), QFont.Weight.DemiBold)
                technical_text = window.catalogue_technical_text.toPlainText()
                self.assertNotIn("Registered output contract", technical_text)
                self.assertNotIn("primary_kind", technical_text)
                self.assertIn("Collection source", technical_text)
                self.assertTrue(window.catalogue_technical_text.isReadOnly())
                self.assertEqual(
                    window.catalogue_technical_text.horizontalScrollBarPolicy(),
                    Qt.ScrollBarPolicy.ScrollBarAlwaysOff,
                )

                def close_artifact_details():
                    dialog = QApplication.activeModalWidget()
                    if dialog is window.catalogue_details:
                        dialog.reject()

                artifact_check_before_review = window._artifact_check_status["A02"]
                QTimer.singleShot(0, close_artifact_details)
                window._inspect_artifact()
                self.assertEqual(
                    window.catalogue_table.cellWidget(1, 3).text(),
                    "Checked",
                )
                self.assertIn("does not certify technical validation",
                              window.catalogue_table.cellWidget(1, 3).toolTip())
                output_description = window.output_info.toPlainText()
                self.assertIn("RUN-{run-id}", output_description)
                self.assertIn("Collection report", output_description)
                self.assertIn("Integrity report", output_description)
                self.assertNotIn("Registered contract:", output_description)
                self.assertNotIn("Destination interface:", output_description)
                self.assertTrue(window.output_info.isReadOnly())
                self.assertEqual(
                    window._artifact_check_status["A02"],
                    artifact_check_before_review,
                )
                window.catalogue_search.clear()
                window.navigate("dashboard")
                window.refresh_activity_timeline()
                self.assertGreater(window.activity_timeline.list.count(), 0)
                self.assertGreater(window.dashboard_charts["memory"].series.count(), 0)

                for page in window.pages:
                    window.navigate(page)
                    self.assertIs(window.stack.currentWidget(), window.pages[page])
                    self.assertEqual(
                        [key for key, widget in window.pages.items() if not widget.isHidden()],
                        [page],
                    )
                self.assertTrue(window.nav_buttons["dashboard"].isCheckable())
                self.assertEqual(set(window.profile_buttons), {"Quick", "Standard", "Custom"})
                stack_layout = window.stack.layout()
                self.assertIsInstance(stack_layout, QStackedLayout)
                assert isinstance(stack_layout, QStackedLayout)
                self.assertEqual(stack_layout.stackingMode(), QStackedLayout.StackingMode.StackOne)
                self.assertIsNone(window.stack.graphicsEffect())
                for page in reversed(list(window.pages)):
                    window.navigate(page)
                    self.assertIs(window.stack.currentWidget(), window.pages[page])
                    self.assertEqual(
                        [key for key, widget in window.pages.items() if not widget.isHidden()],
                        [page],
                    )
                window.refresh_output_cases()
                # Complete the explicit refresh before testing that navigation reuses it.
                self.assertTrue(window._reader.pool.waitForDone(5000))
                self.application.processEvents()
                self.assertIsNotNone(window._listing_key)
                with patch.object(
                    window.output_discovery,
                    "list_files",
                    side_effect=AssertionError("Page navigation must not enumerate output files."),
                ) as list_files:
                    window.navigate("outputs")
                    list_files.assert_not_called()
                with patch.object(window, "refresh_history") as refresh_history:
                    window.navigate("history")
                    refresh_history.assert_not_called()
                window.navigate("monitor")
                monitor_samples = window.monitor_charts["cpu"].series.count()
                dashboard_samples = window.dashboard_charts["cpu"].series.count()
                window.navigate("cases")
                window._sample_resources()
                self.assertEqual(window.monitor_charts["cpu"].series.count(), monitor_samples)
                self.assertEqual(window.dashboard_charts["cpu"].series.count(), dashboard_samples)
                window.resize(1100, 700)
                window.toggle_sidebar()
                self.assertEqual(window.sidebar.width(), 66)
                self.assertEqual(window.collapse_button.toolTip(), "Expand sidebar")
                self.assertEqual(window.collapse_button.accessibleName(), "Expand sidebar")
                self.assertFalse(window.collapse_button.icon().isNull())
                self.assertTrue(window.sidebar_footer.isVisible())
                window.toggle_sidebar()
                self.assertEqual(window.sidebar.width(), 218)
                self.assertEqual(window.collapse_button.toolTip(), "Collapse sidebar")
                self.assertEqual(window.collapse_button.accessibleName(), "Collapse sidebar")
                self.assertTrue(window.sidebar_footer.isVisible())
                preferences.set("reduced_motion", True)
                window.navigate("dashboard")
                self.assertIs(window.stack.currentWidget(), window.pages["dashboard"])
                preferences.set("reduced_motion", False)
                case_before_theme_change = window.active_case
                selection_before_theme_change = {
                    artifact_id
                    for artifact_id, checkbox in window.artifact_checks.items()
                    if checkbox.isChecked()
                }
                active_run_before_theme_change = (window.active_run_id, window.active_run_path)
                self.assertEqual(window.theme_combo.count(), 3)
                self.assertEqual(
                    [window.theme_combo.itemText(index) for index in range(window.theme_combo.count())],
                    ["Light", "Dark", "Ember Glass"],
                )
                self.assertEqual(window.theme_button.text(), "Dark")

                window.set_theme("Light")
                self.assertEqual(preferences.get("theme"), "light")
                self.assertEqual(window.theme_button.text(), "Light")
                MenuFixture.selected = "Light"
                with patch("GUI.ui.main_window.QMenu", MenuFixture):
                    window.settings_theme_button.click()
                self.assertEqual(
                    MenuFixture.last_position,
                    window.settings_theme_button.mapToGlobal(
                        QPoint(0, window.settings_theme_button.height())
                    ),
                )
                MenuFixture.selected = "Dark"
                with patch("GUI.ui.main_window.QMenu", MenuFixture):
                    window.theme_button.click()
                theme_menu = MenuFixture.last_instance
                self.assertIsNotNone(theme_menu)
                self.assertEqual(
                    [item.text() for item in theme_menu.actions()],
                    ["Light", "Dark", "Ember Glass"],
                )
                self.assertEqual(preferences.get("theme"), "dark")
                self.assertEqual(window.theme_combo.currentText(), "Dark")
                self.assertTrue(theme_menu.actions()[0].checked)
                self.assertFalse(theme_menu.actions()[1].checked)
                self.assertEqual(window.theme_button.text(), "Dark")
                window.set_theme("Ember Glass")
                self.assertEqual(preferences.get("theme"), "graphite")
                self.assertEqual(window.theme_combo.currentText(), "Ember Glass")
                self.assertEqual(window.theme_button.text(), "Ember Glass")
                window.set_theme("Light")
                self.assertEqual(window._palette.background, "#F3F6FB")
                self.assertEqual(window._palette.sidebar, "#FFFFFF")
                self.assertEqual(window._palette.raised, "#F6F8FC")
                self.assertEqual(window._palette.surface, "#FFFFFF")
                self.assertEqual(window._palette.accent, "#245ADB")
                self.assertEqual(window._palette.info, "#245ADB")
                self.assertEqual(window._palette.purple, "#7543CF")
                self.assertEqual(window._palette.amber, "#8A5A13")
                self.assertEqual(window._palette.success, "#078474")
                self.assertEqual(window._palette.error, "#C74752")
                self.assertEqual(window.dashboard_charts["cpu"].series.pen().color().name(), "#245adb")
                self.assertEqual(
                    window.dashboard_charts["memory"].series.pen().color().name(),
                    "#078474",
                )
                self.assertEqual(window.dashboard_charts["disk"].series.pen().color().name(), "#7543cf")
                self.assertEqual(
                    self.application.palette().color(QPalette.ColorRole.Window).name(),
                    "#f3f6fb",
                )
                self.assertEqual(
                    self.application.palette().color(QPalette.ColorRole.Base).name(),
                    "#f6f8fc",
                )

                window.set_theme("Ember Glass")
                self.assertEqual(preferences.get("theme"), "graphite")
                self.assertEqual(window._palette, GRAPHITE)
                self.assertEqual(window._palette.background, "#302C2C")
                self.assertEqual(window._palette.sidebar, "#2B2929")
                self.assertEqual(window._palette.content_background, "#34312F")
                self.assertEqual(window._palette.surface, "#393635")
                self.assertEqual(window._palette.raised, "#4A4543")
                self.assertEqual(window._palette.input_background, "#4A4543")
                self.assertEqual(window._palette.border, "#655C56")
                self.assertEqual(window._palette.accent, "#FF916C")
                self.assertEqual(window._palette.focus, "#FFB39A")
                self.assertEqual(window._palette.cpu, "#FFAB80")
                self.assertEqual(window._palette.memory, "#70E0BA")
                self.assertEqual(window._palette.storage, "#F7CD74")
                self.assertEqual(window._palette.success, "#70E0BA")
                self.assertEqual(window._palette.warning, "#F7CD74")
                self.assertEqual(window._palette.error, "#FF9A8D")
                graphite_stylesheet = stylesheet("graphite")
                self.assertIn(
                    "QPushButton:disabled {\n            background: #393635;",
                    graphite_stylesheet,
                )
                self.assertIn(
                    'QPushButton[buttonRole="primary"]:disabled {\n            background: #393635;',
                    graphite_stylesheet,
                )
                self.assertIn(
                    "QPushButton:disabled {\n            background: #FFFFFF;",
                    stylesheet("light"),
                )
                self.assertIn(
                    'QPushButton[buttonRole="primary"]:disabled {\n            background: #F6F8FC;',
                    stylesheet("light"),
                )
                self.assertIn(
                    "QPushButton:focus {\n            border-color: #FFB39A;",
                    graphite_stylesheet,
                )
                self.assertIn("QPushButton:focus", stylesheet("light"))
                self.assertIn("QPushButton:focus", stylesheet("dark"))
                self.assertIn(
                    "QPlainTextEdit QWidget#qt_scrollarea_viewport {\n            background: #4A4543;",
                    graphite_stylesheet,
                )
                self.assertIn(
                    "QPlainTextEdit:disabled QWidget#qt_scrollarea_viewport {\n            background: #393635;",
                    graphite_stylesheet,
                )
                self.assertEqual(window.dashboard_charts["cpu"].series.pen().color().name(), "#ffab80")
                self.assertEqual(window.dashboard_charts["memory"].series.pen().color().name(), "#70e0ba")
                self.assertEqual(window.dashboard_charts["disk"].series.pen().color().name(), "#f7cd74")
                self.assertEqual(
                    self.application.palette().color(QPalette.ColorRole.Window).name(),
                    "#302c2c",
                )
                self.assertEqual(
                    self.application.palette().color(QPalette.ColorRole.Base).name(),
                    "#4a4543",
                )
                self.assertEqual(
                    self.application.palette().color(QPalette.ColorGroup.Disabled, QPalette.ColorRole.Base).name(),
                    "#393635",
                )

                window.set_theme("Dark")
                self.assertEqual(preferences.get("theme"), "dark")
                self.assertEqual(window._palette.background, "#101827")
                self.assertEqual(window._palette.sidebar, "#101827")
                self.assertEqual(window._palette.surface, "#192438")
                self.assertEqual(window._palette.raised, "#233149")
                self.assertEqual(window._palette.accent, "#245ADB")
                self.assertEqual(window._palette.info, "#76BCFF")
                self.assertEqual(window._palette.purple, "#C5A1FF")
                self.assertEqual(window._palette.amber, "#F7CD74")
                self.assertEqual(window._palette.success, "#41D2BC")
                self.assertEqual(window._palette.error, "#FF8B83")
                self.assertEqual(window.dashboard_charts["cpu"].series.pen().color().name(), "#71afff")
                self.assertEqual(
                    window.dashboard_charts["memory"].series.pen().color().name(),
                    "#41d2bc",
                )
                self.assertEqual(window.dashboard_charts["disk"].series.pen().color().name(), "#c5a1ff")
                self.assertEqual(
                    self.application.palette().color(QPalette.ColorRole.Window).name(),
                    "#101827",
                )
                self.assertEqual(
                    self.application.palette().color(QPalette.ColorRole.Base).name(),
                    "#233149",
                )
                window.set_theme("Ember Glass")
                self.assertEqual(preferences.get("theme"), "graphite")
                self.assertEqual(window.theme_combo.currentText(), "Ember Glass")
                self.assertIs(window.active_case, case_before_theme_change)
                self.assertEqual(
                    {
                        artifact_id
                        for artifact_id, checkbox in window.artifact_checks.items()
                        if checkbox.isChecked()
                    },
                    selection_before_theme_change,
                )
                self.assertEqual(
                    (window.active_run_id, window.active_run_path),
                    active_run_before_theme_change,
                )
                restarted_window = MainWindow(
                    PROJECT_ROOT,
                    database,
                    registry,
                    window.case_service,
                    audit,
                    preferences,
                    window.acquisition,
                    window.output_discovery,
                    window.readiness,
                )
                try:
                    self.assertEqual(preferences.get("theme"), "graphite")
                    self.assertEqual(restarted_window.theme_combo.currentText(), "Ember Glass")
                    self.assertEqual(restarted_window.theme_button.text(), "Ember Glass")
                finally:
                    restarted_window.close()
                self.assertEqual(color_for(DARK, "memory"), "#41D2BC")
                self.assertEqual(color_for(LIGHT, "storage"), "#7543CF")
                self.assertEqual(color_for(GRAPHITE, "cpu"), "#FFAB80")
                self.assertEqual(color_for(window._palette, "success"), "#70E0BA")
            finally:
                window.close()

    def test_review_plan_records_contextual_check_status_separately_from_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            os.environ["LOCALAPPDATA"] = str(temporary_path / "local")
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage_parent))
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                preferences,
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            try:
                case = window.case_service.create(
                    "Check status fixture",
                    "TEST-CHECK-STATUS",
                    "GUI test",
                    "",
                    storage_parent,
                )
                window._set_active_case(case)
                window.profile_combo.setCurrentText("Custom")
                window.acquisition.profiles.clear_custom()
                window.acquisition.profiles.set_custom("A06", True)
                window.acquisition.profiles.set_custom("A10", True)
                window._profile_changed("Custom")
                self.assertIn("Ready to run: 0", window.plan_summary.toPlainText())
                self.assertIn(
                    "Action required: Review prerequisite blockers in the plan.",
                    window.plan_summary.toPlainText(),
                )

                def row_status(artifact_id: str) -> str:
                    row = window._artifact_table_rows[artifact_id]
                    badge = window.artifact_table.cellWidget(row, 3)
                    return badge.property("checkStatus")

                self.assertEqual(window.artifact_table.horizontalHeaderItem(3).text(), "Plan status")
                self.assertEqual(window.catalogue_table.horizontalHeaderItem(3).text(), "Readiness")
                self.assertEqual(row_status("A08"), "Not checked")
                self.assertEqual(row_status("A10"), "Not checked")
                self.assertEqual(
                    window.catalogue_table.cellWidget(
                        window._artifact_table_rows["A10"], 3
                    ).text(),
                    "Pending",
                )

                observed_states: dict[str, str] = {}

                def observe_preflight(artifact: Artifact) -> None:
                    artifact_id = artifact.artifact_id
                    observed_states[artifact_id] = row_status(artifact_id)

                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch.object(
                        window.collector_adapter,
                        "preflight",
                        side_effect=observe_preflight,
                    ),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()

                self.assertEqual(
                    observed_states,
                    {"A06": "Checking…", "A08": "Not checked", "A10": "Checking…"},
                )
                self.assertEqual(row_status("A06"), "Checked")
                self.assertEqual(row_status("A10"), "Checked")
                self.assertEqual(row_status("A08"), "Not checked")
                self.assertIn("Profile: Custom", window.plan_summary.toPlainText())
                self.assertIn("Selected artifacts: 2", window.plan_summary.toPlainText())
                self.assertIn("Ready to run: 1", window.plan_summary.toPlainText())
                self.assertIn(
                    "Prerequisite: A08 — Registry Hives",
                    window.plan_summary.toPlainText(),
                )
                self.assertIn(
                    "Action required: Review prerequisite blockers in the plan.",
                    window.plan_summary.toPlainText(),
                )
                self.assertIn(
                    f"Output: {window._reviewed_layout.run_path}",
                    window.plan_summary.toPlainText(),
                )
                self.assertNotIn("cannot consume", window.plan_summary.toPlainText())
                self.assertNotIn("Scheduled (", window.plan_summary.toPlainText())
                self.assertFalse(window._artifact_check_details["A10"].startswith("Ready"))

                window.artifact_checks["A06"].setChecked(False)
                self.assertEqual(row_status("A10"), "Not checked")
                self.assertEqual(row_status("A06"), "Not checked")
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch.object(window.collector_adapter, "preflight"),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()
                self.assertEqual(row_status("A10"), "Checked")
                self.assertEqual(row_status("A08"), "Not checked")
                self.assertFalse(window.start_acquisition_button.isEnabled())
                self.assertIn(
                    "Action required: Review prerequisite blockers in the plan.",
                    window.plan_summary.toPlainText(),
                )

                window.artifact_checks["A10"].setChecked(False)
                window.artifact_checks["A06"].setChecked(True)
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=False),
                    patch.object(window.collector_adapter, "preflight"),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()
                self.assertEqual(row_status("A06"), "Checked")
                self.assertIn("Administrator access is required", window.plan_summary.toPlainText())
                self.assertFalse(window.start_acquisition_button.isEnabled())

                window.artifact_checks["A06"].setChecked(False)
                window.artifact_checks["A10"].setChecked(True)
                changed_parent = temporary_path / "alternate-cases"
                changed_parent.mkdir()
                preferences.set("storage_parent", str(changed_parent))
                window._update_selection_summary()
                self.assertEqual(row_status("A10"), "Not checked")
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch.object(window.collector_adapter, "preflight"),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()
                self.assertEqual(row_status("A10"), "Checked")
                with patch.dict(os.environ, {"CUSTOS_USER_SID": "S-1-5-21-fixture"}):
                    window._filter_artifacts()
                    self.assertEqual(row_status("A10"), "Not checked")

                with self.assertLogs("GUI.ui.main_window", level="ERROR"):
                    with (
                        patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                        patch.object(
                            window.collector_adapter,
                            "preflight",
                            side_effect=RuntimeError("fixture preflight crash"),
                        ),
                    ):
                        window.review_plan()
                self.assertEqual(row_status("A10"), "Not checked")
                self.assertIn(
                    "Action required: Preflight was interrupted; review again.",
                    window.plan_summary.toPlainText(),
                )
                self.assertNotIn("fixture preflight crash", window.plan_summary.toPlainText())
                self.assertIn("fixture preflight crash", window._artifact_check_details["A10"])
                self.assertFalse(window.start_acquisition_button.isEnabled())
            finally:
                window.close()

    def test_reviewed_plan_starts_once_without_a_second_confirmation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            os.environ["LOCALAPPDATA"] = str(temporary_path / "local")
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage_parent))
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                preferences,
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            try:
                case = window.case_service.create(
                    "Reviewed acquisition fixture",
                    "TEST-REVIEW",
                    "GUI test",
                    "",
                    storage_parent,
                )
                case = finalize_new_case_layout(
                    case,
                    storage_parent,
                    database,
                    audit,
                    window.case_service,
                )
                window._set_active_case(case)
                window.profile_combo.setCurrentText("Custom")
                window.acquisition.profiles.set_custom("A02", True)
                window._profile_changed("Custom")
                reviewed_run_path = window._pending_prerequisite_layout.run_path

                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ) as review_dialog,
                ):
                    window.review_plan()
                    self.assertTrue(window.start_acquisition_button.isEnabled())
                    self.assertEqual(window._reviewed_layout.run_path, reviewed_run_path)
                    with (
                        patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                        patch.object(window, "_start_next_job") as start_jobs,
                    ):
                        window.start_acquisition()
                        self.assertEqual(
                            window.stack.currentWidget(),
                            window.pages["monitor"],
                        )
                        self.assertIsNotNone(window.active_run_id)
                        self.assertEqual(window.active_run_path, reviewed_run_path)
                        start_jobs.assert_called_once()

                        first_run_id = window.active_run_id
                        window.start_acquisition()
                        self.assertEqual(window.active_run_id, first_run_id)
                        start_jobs.assert_called_once()
                    self.assertEqual(review_dialog.call_count, 1)

                with database.connect() as connection:
                    run_count = connection.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
                self.assertEqual(run_count, 1)
            finally:
                window.close()

    def test_reviewed_plan_preflight_failure_requires_another_review(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            os.environ["LOCALAPPDATA"] = str(temporary_path / "local")
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage_parent))
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                preferences,
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            try:
                case = window.case_service.create(
                    "Preflight fixture",
                    "TEST-PREFLIGHT",
                    "GUI test",
                    "",
                    storage_parent,
                )
                case = finalize_new_case_layout(
                    case,
                    storage_parent,
                    database,
                    audit,
                    window.case_service,
                )
                window._set_active_case(case)
                window.profile_combo.setCurrentText("Custom")
                window.acquisition.profiles.set_custom("A02", True)
                window._profile_changed("Custom")

                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch(
                        "GUI.ui.main_window.AcquisitionPlanDialog.exec",
                        return_value=QDialog.DialogCode.Accepted,
                    ),
                ):
                    window.review_plan()
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch.object(
                        window.collector_adapter,
                        "preflight",
                        side_effect=ServiceError("Fixture tool became unavailable."),
                    ),
                    patch.object(window.run_store, "create_run") as create_run,
                    patch.object(window, "_start_next_job") as start_jobs,
                ):
                    window.start_acquisition()
                self.assertIsNone(window.active_run_id)
                self.assertIn("Fixture tool became unavailable", window.acquisition_start_reason.text())
                self.assertIsNone(window._reviewed_plan)
                create_run.assert_not_called()
                start_jobs.assert_not_called()
            finally:
                window.close()

    def test_status_pill_reserves_readable_padding_for_full_status_text(self) -> None:
        badge = StatusPill("Partial results", "warning")
        metrics = badge.fontMetrics()
        self.assertGreaterEqual(
            badge.sizeHint().width(),
            metrics.horizontalAdvance("Partial results") + 28,
        )
        self.assertGreaterEqual(badge.sizeHint().height(), 32)
        self.assertEqual(badge.sizePolicy().horizontalPolicy(), QSizePolicy.Policy.Fixed)
        badge.set_status("Successful", "ready")
        self.assertGreaterEqual(
            badge.sizeHint().width(),
            metrics.horizontalAdvance("Successful") + 28,
        )
        badge.show()
        self.application.processEvents()
        self.assertTrue(badge.isVisible())
        badge.close()

    def test_output_browser_tracks_active_case_and_explicit_historical_browse(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage_parent))
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                preferences,
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            try:
                cases = []
                for index in range(3):
                    case = window.case_service.create(
                        f"Output context {index}",
                        f"OUT-{index}",
                        "GUI test",
                        "",
                        storage_parent,
                    )
                    cases.append(
                        finalize_new_case_layout(
                            case,
                            storage_parent,
                            database,
                            audit,
                            window.case_service,
                        )
                    )

                window._set_active_case(cases[0])
                self.assertEqual(window.output_case_combo.currentData(), cases[0].case_id)
                window._set_active_case(cases[1])
                self.assertEqual(window.output_case_combo.currentData(), cases[1].case_id)

                window.output_case_combo.setCurrentIndex(
                    window.output_case_combo.findData(cases[0].case_id)
                )
                window._output_case_activated()
                self.assertTrue(window._output_context_pinned)
                window._set_active_case(cases[2])
                self.assertEqual(window.output_case_combo.currentData(), cases[0].case_id)

                window.output_case_combo.setCurrentIndex(
                    window.output_case_combo.findData(cases[2].case_id)
                )
                window._output_case_activated()
                self.assertFalse(window._output_context_pinned)
                window._set_active_case(cases[1])
                self.assertEqual(window.output_case_combo.currentData(), cases[1].case_id)
                self.assertEqual(window.output_run_combo.count(), 0)
                self.assertEqual(
                    window.outputs_empty.title_label.text(),
                    "No acquisitions recorded for this case",
                )
                missing_run_path = temporary_path / "historical" / "RUN-missing"
                missing_directory = window.output_discovery.list_files(missing_run_path)
                window._listing_key = (cases[1].case_id, "fixture-run")
                window._listing_summary = "Run status: Partial."
                window._outputs_ready(missing_directory, "")
                self.assertEqual(window.output_table.rowCount(), 1)
                self.assertEqual(window.output_table.item(0, 0).text(), "—")
                self.assertEqual(
                    window.output_table.item(0, 4).text(),
                    "Recorded directory unavailable",
                )
                self.assertEqual(
                    window.output_record_details.fields[1][2].text(),
                    "Recorded output directory",
                )
            finally:
                window.close()

    def test_monitor_reports_failed_run_and_reason(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            os.environ["LOCALAPPDATA"] = str(temporary_path / "local")
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage_parent))
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                preferences,
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            try:
                case = window.case_service.create(
                    "Failure fixture",
                    "TEST-002",
                    "GUI test",
                    "",
                    storage_parent,
                )
                window._set_active_case(case)
                plan = window.acquisition.build_plan("Custom", {"A02", "A10"})
                layout = build_run_layout(storage_parent, case, plan, registry)
                run_path = window.run_store.create_run(
                    case,
                    plan,
                    layout,
                    storage_confirmed=True,
                )
                run_store = window.run_store
                run_store.mark_run_started(layout.run_id, run_path)
                run_store.mark_job_started(layout.run_id, "A02")
                reason = "Collector returned exit code 1."
                run_store.finish_job(
                    layout.run_id,
                    "A02",
                    "failed",
                    1,
                    "[stdout]\n\n[stderr]\nAccessDenied",
                    reason,
                )
                run_store.update_job_manifest(run_path, "A02", "failed", reason)
                summary = (
                    "0 successful, 0 partial, 1 failed, 0 cancelled, 0 preflight blocked.\n"
                    "Traceback (most recent call last): FileNotFoundError: "
                    + (r"C:\Users\Examiner\Collected Artifacts\Prerequisite Artifact Result " * 12)
                )
                run_store.finish_run(layout.run_id, run_path, "failed", summary)

                window.resize(1366, 768)
                window.show()
                window.navigate("monitor")
                window.refresh_monitor(layout.run_id)
                self.application.processEvents()
                self.assertIn("Acquisition finished with failures", window.monitor_status.text())
                self.assertIn("1 selected artifact(s) blocked before execution", window.monitor_status.text())
                self.assertNotIn("Traceback", window.monitor_status.text())
                self.assertEqual(window.monitor_status.toolTip(), summary)
                self.assertEqual(
                    window.monitor_scroll.horizontalScrollBarPolicy(),
                    Qt.ScrollBarPolicy.ScrollBarAlwaysOff,
                )
                self.assertLessEqual(
                    window.monitor_scroll.widget().width(),
                    window.monitor_scroll.viewport().width(),
                )
                self.assertEqual(window.monitor_scroll.horizontalScrollBar().maximum(), 0)
                self.assertEqual(window.monitor_scroll.verticalScrollBar().maximum(), 0)
                stable_geometry = (
                    window.monitor_content.height(),
                    window.monitor_metrics["queued"].height(),
                    window.monitor_charts["cpu"].height(),
                    window.monitor_table.height(),
                    window.run_timeline.height(),
                    window.cancel_current_button.y(),
                )
                window.monitor_table.setRowCount(50)
                self.application.processEvents()
                self.assertEqual(
                    stable_geometry,
                    (
                        window.monitor_content.height(),
                        window.monitor_metrics["queued"].height(),
                        window.monitor_charts["cpu"].height(),
                        window.monitor_table.height(),
                        window.run_timeline.height(),
                        window.cancel_current_button.y(),
                    ),
                )
                window.refresh_monitor(layout.run_id)
                self.application.processEvents()
                self.assertEqual(window.monitor_metrics["failed"].value_label.text(), "1")
                self.assertEqual(window.monitor_table.rowCount(), 2)
                self.assertIn(reason, window.monitor_current_detail.text())
                badge = window.monitor_table.cellWidget(0, 1)
                self.assertEqual(badge.toolTip(), reason)
                blocked_badge = window.monitor_table.cellWidget(1, 1)
                self.assertEqual(blocked_badge.text(), "Prerequisite required")
                self.assertIn("A10", window.monitor_table.item(1, 0).text())
                self.assertIn("A08", blocked_badge.toolTip())
                window._append_diagnostics(f"[A02] Reason: {reason}")
                window.copy_diagnostics()
                self.assertIn(reason, QApplication.clipboard().text())

                run_store.finish_job(layout.run_id, "A02", "succeeded", 0, "")
                run_store.update_job_manifest(run_path, "A02", "succeeded", "")
                run_store.finish_run(layout.run_id, run_path, "succeeded")
                window.refresh_monitor(layout.run_id)
                self.assertIn(
                    "Acquisition completed with selected artifacts blocked",
                    window.monitor_status.text(),
                )
                self.assertEqual(
                    window.monitor_run_badge.text(),
                    "Completed with blocked selections",
                )
                self.assertEqual(
                    window.monitor_run_badge.property("badgeTone"),
                    "warning",
                )
                window.navigate("dashboard")
                window._update_dashboard_metrics()
                self.application.processEvents()
                self.assertEqual(window.dashboard_latest_summary.text(), "Custom")
                self.assertEqual(window.dashboard_total.text(), "2")
                self.assertTrue(window.dashboard_duration.text())
                info_labels = [
                    widget.text()
                    for widget in window.dashboard_acquisition_info.findChildren(QLabel)
                ]
                self.assertEqual(
                    info_labels,
                    [
                        "Acquisition profile",
                        "Custom",
                        "Duration",
                        window.dashboard_duration.text(),
                        "Total artifacts",
                        "2",
                    ],
                )
                chart_size = window.dashboard_outcome_chart.size()
                chart_counts = dict(window.dashboard_outcome_chart._counts)
                for theme in ("Light", "Dark", "Ember Glass"):
                    window.set_theme(theme)
                    self.application.processEvents()
                    self.assertEqual(window.dashboard_latest_summary.text(), "Custom")
                    self.assertEqual(window.dashboard_total.text(), "2")
                    self.assertEqual(window.dashboard_outcome_chart.size(), chart_size)
                    self.assertEqual(window.dashboard_outcome_chart._counts, chart_counts)
                for collapsed in (False, True):
                    if window._sidebar_collapsed != collapsed:
                        window.toggle_sidebar()
                    window.resize(640, 540)
                    self.application.processEvents()
                    self.assertEqual(window.dashboard_latest_summary.text(), "Custom")
                    self.assertEqual(window.dashboard_total.text(), "2")
                    self.assertGreater(
                        window.dashboard_latest_summary.width(),
                        0,
                    )
            finally:
                window.close()


if __name__ == "__main__":
    unittest.main()
