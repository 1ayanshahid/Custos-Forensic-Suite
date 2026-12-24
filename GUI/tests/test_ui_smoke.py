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

from PySide6.QtCore import QEvent, QPoint, QProcess, QRect, QTimer, Qt
from PySide6.QtGui import QColor, QFont, QPalette, QTextCursor
from PySide6.QtTest import QSignalSpy, QTest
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
    QTableWidgetItem,
    QVBoxLayout,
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
from GUI.services.outputs import OutputDiscoveryService, OutputFile
from GUI.services.case_details import load_case_details
from GUI.services.readiness import ReadinessService
from GUI.ui.design_tokens import (
    DARK,
    GRAPHITE,
    LIGHT,
    apply_theme,
    color_for,
    stylesheet,
)
from GUI.ui.case_details_dialog import CaseDetailsDialog
from GUI.ui.components import (
    BADGE_COLORS,
    RecordDetailsPanel,
    StatusPill,
    _graph_timestamp,
)
from GUI.ui.help_dialogs import CustosUseGuideDialog, PrerequisitePolicyDialog
from GUI.ui.main_window import AcquisitionPlanDialog, MainWindow
from GUI.ui.prerequisite_dialog import PrerequisiteReviewDialog
from GUI.ui.studio_widgets import ExpandableTextGrid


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

                def click_plan_action(label: str) -> None:
                    dialog = QApplication.activeModalWidget()
                    self.assertIsInstance(dialog, AcquisitionPlanDialog)
                    action = next(
                        candidate
                        for candidate in dialog.button_box.buttons()
                        if candidate.text() == label
                    )
                    self.assertTrue(action.isVisible())
                    self.assertTrue(
                        dialog.button_box.button(QDialogButtonBox.StandardButton.Ok).isHidden()
                    )
                    action.click()

                window.profile_combo.setCurrentText("Quick")
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch.object(window.collector_adapter, "preflight"),
                    patch.object(window, "start_acquisition") as start_quick,
                ):
                    QTimer.singleShot(0, lambda: click_plan_action("Start Acquisition"))
                    window.review_plan()
                    start_quick.assert_called_once_with()
                    self.assertIsNone(window.active_run_id)

                window.profile_combo.setCurrentText("Standard")
                with (
                    patch("GUI.ui.main_window.is_windows_administrator", return_value=True),
                    patch.object(window.collector_adapter, "preflight"),
                    patch.object(window, "review_prerequisite_collection") as review_policy,
                ):
                    QTimer.singleShot(
                        0,
                        lambda: click_plan_action("Check Prerequisite Policy"),
                    )
                    window.review_plan()
                    review_policy.assert_called_once_with()
                    self.assertIsNone(window.active_run_id)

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
                original_prerequisite_status = window._prerequisite_results["A08"]["status"]
                for unsuccessful_status in ("partial", "failed"):
                    window._prerequisite_results["A08"]["status"] = unsuccessful_status
                    with patch("GUI.ui.main_window.QMessageBox") as completion_dialog:
                        window._show_prerequisite_completion_prompt()
                        completion_dialog.assert_not_called()
                window._prerequisite_results["A08"]["status"] = original_prerequisite_status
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

                standard_plan = window._reviewed_plan
                window._reviewed_plan = replace(standard_plan, profile="Standard")
                window._prerequisite_completion_prompt_shown = False

                def inspect_standard_completion(later: bool) -> None:
                    prompt = QApplication.activeModalWidget()
                    self.assertIsInstance(prompt, QMessageBox)
                    self.assertEqual(prompt.windowTitle(), "Prerequisite Collection Completed")
                    self.assertEqual(prompt.text(), "Prerequisites Collected Successfully")
                    self.assertEqual(
                        prompt.informativeText(),
                        "The required prerequisite artifacts have been collected successfully. "
                        "You can now start the Standard acquisition.",
                    )
                    self.assertIn(f"Case reference: {case.reference}", prompt.detailedText())
                    self.assertIn("Profile: Standard", prompt.detailedText())
                    self.assertIn("Prerequisite jobs completed: 1", prompt.detailedText())
                    self.assertIn("Selected artifacts ready to run: 1", prompt.detailedText())
                    expected = "Later" if later else "Start Standard Acquisition"
                    button = next(
                        candidate
                        for candidate in prompt.findChildren(QPushButton)
                        if candidate.text() == expected
                    )
                    self.assertEqual(
                        button.property("buttonRole"),
                        "secondary" if later else "primary",
                    )
                    button.click()

                with patch.object(window, "start_acquisition") as start_standard:
                    QTimer.singleShot(
                        0,
                        lambda: inspect_standard_completion(later=True),
                    )
                    window._show_prerequisite_completion_prompt()
                    start_standard.assert_not_called()

                window._prerequisite_completion_prompt_shown = False
                with patch.object(window, "start_acquisition") as start_standard:
                    QTimer.singleShot(
                        0,
                        lambda: inspect_standard_completion(later=False),
                    )
                    window._show_prerequisite_completion_prompt()
                    start_standard.assert_called_once_with()
                window._reviewed_plan = standard_plan
                self.assertIsNone(window.active_run_id)
                self.assertEqual(window._prerequisite_run_id, layout.run_id)
                self.assertIsNotNone(window._current_prerequisite_inputs())
                with patch("GUI.ui.main_window.QMessageBox") as duplicate_completion:
                    window._show_prerequisite_completion_prompt()
                    duplicate_completion.assert_not_called()

                self.assertEqual(launched_destinations, [expected_destination])
                self.assertEqual(
                    expected_destination,
                    layout.run_path
                    / "Prerequisite Artifact Result"
                    / "A08 - Registry Hives",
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
                self.assertGreaterEqual(summary.minimumHeight(), 150)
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
                self.assertEqual(prerequisite_y, start_y)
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
                self.assertEqual(
                    {
                        profile: card.accessibleName()
                        for profile, card in window.profile_buttons.items()
                    },
                    {
                        "Quick": "Quick (QCK)",
                        "Standard": "Standard (STD)",
                        "Custom": "Custom (CUS)",
                    },
                )
                self.assertEqual(
                    {
                        profile: card.name
                        for profile, card in window.profile_buttons.items()
                    },
                    {"Quick": "Quick", "Standard": "Standard", "Custom": "Custom"},
                )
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
                self.assertIn("Acquisition profiles", guide_dialog.content_text.toPlainText())
                self.assertIn("Run-local paths are supplied explicitly", policy_dialog.content_text.toPlainText())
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
                guide_dialog.search_edit.setText("Inspect Case")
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
                window._resize_catalogue_details()
                QApplication.processEvents()
                self.assertEqual(window.catalogue_detail_status.text(), "Unchecked")
                artifact_description = window.catalogue_detail_description.toPlainText()
                self.assertIn("What it collects", artifact_description)
                self.assertIn("Windows Toolhelp", artifact_description)
                self.assertIn("system threads", artifact_description)
                self.assertNotIn("primary_kind", artifact_description)
                self.assertLessEqual(window.catalogue_detail_description.height(), 360)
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
                self.assertEqual(window.output_table.topLevelItemCount(), 1)
                parent = window.output_table.topLevelItem(0)
                self.assertEqual(parent.text(0), "—")
                parent.setExpanded(True)
                child = parent.child(0)
                self.assertEqual(child.text(4), "Recorded directory unavailable")
                self.assertIn(
                    "Recorded outputs",
                    window.output_record_details.fields[0][2].text(),
                )
            finally:
                window.close()

    def test_audit_partial_event_uses_partial_badge_without_record_details_panel(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                PreferenceService(database),
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            try:
                details = {
                    "artifact_id": "A02",
                    "reason": "Fixture limitation",
                    "diagnostic": "Long retained audit detail " * 100,
                }
                audit.record(
                    "artifact.partial",
                    severity="info",
                    details=details,
                )
                window.stack.setCurrentWidget(window.pages["audit"])
                window.resize(1500, 900)
                window.show()
                window.refresh_audit()
                self.application.processEvents()

                self.assertEqual(window.audit_table.rowCount(), 1)
                partial_badge = window.audit_table.item(0, 1)
                self.assertEqual(partial_badge.text(), "Partial")
                self.assertEqual(partial_badge.data(Qt.UserRole + 1), "partial")
                self.assertIn("Recorded severity: Info", partial_badge.toolTip())
                self.assertFalse(hasattr(window, "audit_record_details"))

                details_index = window.audit_table.model().index(0, 4)
                details_rect = window.audit_table.visualRect(details_index)
                details_link = window.audit_table.expandable_delegate.link_rect(
                    details_rect,
                    details_index,
                )
                self.assertTrue(details_link.isValid())
                original_height = window.audit_table.rowHeight(0)
                QTest.mouseClick(
                    window.audit_table.viewport(),
                    Qt.MouseButton.LeftButton,
                    pos=details_link.center(),
                )
                self.application.processEvents()
                event_id = str(window._visible_audit_events[0][0]["event_id"])
                self.assertIn(
                    event_id,
                    window.audit_table.expandable_delegate.expanded_ids,
                )
                self.assertGreater(window.audit_table.rowHeight(0), original_height)
                full_details = str(window._visible_audit_events[0][0]["details_json"])
                self.assertEqual(
                    window.audit_table.expandable_delegate.full_text(
                        window.audit_table.model().index(0, 4)
                    ),
                    "Artifact ID: A02 · Error: Fixture limitation · "
                    f"Diagnostic: {details['diagnostic']}",
                )
                window.copy_audit_event()
                self.assertIn(
                    "Long retained audit detail",
                    self.application.clipboard().text(),
                )
                self.assertEqual(
                    json.loads(self.application.clipboard().text())["details_json"],
                    full_details,
                )

                expanded_index = window.audit_table.model().index(0, 4)
                less_link = window.audit_table.expandable_delegate.link_rect(
                    window.audit_table.visualRect(expanded_index),
                    expanded_index,
                )
                QTest.mouseClick(
                    window.audit_table.viewport(),
                    Qt.MouseButton.LeftButton,
                    pos=less_link.center(),
                )
                self.application.processEvents()
                self.assertNotIn(
                    event_id,
                    window.audit_table.expandable_delegate.expanded_ids,
                )
                self.assertEqual(window.audit_table.rowHeight(0), original_height)
            finally:
                window.close()

    def test_recorded_hash_card_shows_and_copies_the_complete_digest(self) -> None:
        parent = QWidget()
        layout = QVBoxLayout(parent)
        layout.setContentsMargins(0, 0, 0, 0)
        panel = RecordDetailsPanel(
            parent,
            compact=True,
            evidence_actions=True,
        )
        layout.addWidget(panel)
        parent.output_record_details = panel
        first_digest = "ab" * 32
        panel.set_record(
            [
                (
                    "Artifact",
                    "A07 - Scheduled Tasks\nEnumeration",
                    "folder",
                    "",
                    1,
                ),
                ("Integrity Verification", "Verified", "check", "ready", 1),
                ("Hash Algorithm", "SHA-256", "info", "", 1),
                ("Recorded Hash", first_digest, "hash", "", 1),
                ("File Format", "JSON - preview truncated", "file", "", 1),
                ("Acquisition Outcome", "partial", "activity", "warning", 1),
                ("Acquisition Profile", "Standard", "download", "", 1),
                ("Evidence Location", r"C:\evidence\sample.json", "folder", "", 1),
            ]
        )
        panel.set_evidence_location_path(r"C:\evidence\sample.json")
        panel.recordedHashCopyRequested.connect(
            lambda digest: MainWindow._copy_recorded_hash(parent, digest)
        )
        copy_button = panel.findChild(QPushButton, "btnCopyRecordedHash")
        self.assertIsNotNone(copy_button)
        displayed_hash = panel.fields[3][2]
        hash_tile = panel.fields[3][3]
        evidence_value = panel.fields[7][2]
        evidence_tile = panel.fields[7][3]
        open_button = panel.findChild(QPushButton, "btnOpenEvidenceFolder")
        copy_path_button = panel.findChild(QPushButton, "btnCopyEvidencePath")
        self.assertIsNotNone(open_button)
        self.assertIsNotNone(copy_path_button)
        self.assertEqual(evidence_value.text(), "")
        self.assertEqual(evidence_value.toolTip(), "")
        evidence_action_spy = QSignalSpy(panel.evidencePathAction)

        original_stylesheet = self.application.styleSheet()
        original_palette = QPalette(self.application.palette())
        scheduled = []

        def mapped_rect(widget, ancestor):
            return QRect(widget.mapTo(ancestor, QPoint()), widget.size())

        def assert_button_border(button):
            image = button.grab().toImage()
            scale = image.devicePixelRatio()
            self.assertLessEqual(
                abs(image.width() - button.width() * scale),
                1,
            )
            self.assertLessEqual(
                abs(image.height() - button.height() * scale),
                1,
            )
            bottom = image.pixelColor(image.width() // 2, image.height() - 1)
            top = image.pixelColor(image.width() // 2, 0)
            self.assertEqual(bottom, top)
            for corner_x, corner_y in (
                (0, 0),
                (image.width() - 1, 0),
                (0, image.height() - 1),
                (image.width() - 1, image.height() - 1),
            ):
                self.assertNotEqual(
                    bottom,
                    image.pixelColor(corner_x, corner_y),
                )

        try:
            self.assertTrue(copy_button.isEnabled())
            self.assertEqual(copy_button.toolTip(), "Copy complete recorded hash")
            for theme_index, theme in enumerate(("light", "dark")):
                apply_theme(self.application, theme)
                for width, height in ((1366, 768), (1600, 900), (1920, 1080)):
                    parent.resize(width, height)
                    parent.show()
                    parent.activateWindow()
                    parent.raise_()
                    self.application.processEvents()
                    self.application.processEvents()

                    self.assertEqual(displayed_hash.accessibleName(), first_digest)
                    self.assertEqual(
                        displayed_hash.property("recordedHash"),
                        first_digest,
                    )
                    self.assertEqual(displayed_hash.toolTip(), first_digest)
                    self.assertFalse(displayed_hash.wordWrap())
                    self.assertNotIn("\n", displayed_hash.text())
                    self.assertTrue(displayed_hash.text().endswith("\u2026"))
                    self.assertEqual(
                        displayed_hash.text(),
                        displayed_hash.fontMetrics().elidedText(
                            first_digest,
                            Qt.TextElideMode.ElideRight,
                            displayed_hash.contentsRect().width(),
                        ),
                    )
                    self.assertGreaterEqual(
                        copy_button.height(),
                        copy_button.sizeHint().height(),
                    )
                    copy_rect = mapped_rect(copy_button, hash_tile)
                    hash_value_rect = mapped_rect(displayed_hash, hash_tile)
                    self.assertGreaterEqual(
                        hash_value_rect.top() - copy_rect.bottom() - 1,
                        8,
                    )
                    self.assertLessEqual(
                        hash_value_rect.top() - copy_rect.bottom() - 1,
                        10,
                    )
                    title = panel.fields[3][0]
                    self.assertLessEqual(
                        abs(
                            copy_button.geometry().center().y()
                            - title.geometry().center().y()
                        ),
                        1,
                    )
                    for field_index in (0, 1, 2):
                        title, mark, value, tile = panel.fields[field_index]
                        title_rect = mapped_rect(title, tile)
                        value_rect = mapped_rect(value, tile)
                        heading_value_gap = (
                            value_rect.top() - title_rect.bottom() - 1
                        )
                        self.assertGreaterEqual(heading_value_gap, 8)
                        self.assertLessEqual(heading_value_gap, 10)
                        layout = tile.layout()
                        top_padding = (
                            title_rect.top() - layout.contentsMargins().top()
                        )
                        bottom_padding = (
                            tile.height()
                            - layout.contentsMargins().bottom()
                            - value_rect.bottom()
                            - 1
                        )
                        self.assertLessEqual(
                            abs(top_padding - bottom_padding),
                            2,
                        )
                        self.assertGreaterEqual(top_padding, 6)
                        if field_index == 0 and width == 1366:
                            self.assertGreater(
                                value.height(),
                                value.fontMetrics().height(),
                            )
                        self.assertTrue(
                            layout.contentsRect().contains(title_rect)
                        )
                        self.assertTrue(
                            layout.contentsRect().contains(value_rect)
                        )
                        self.assertLessEqual(
                            abs(
                                mapped_rect(mark, tile).center().y()
                                - title_rect.center().y()
                            ),
                            1,
                        )
                    self.assertEqual(
                        panel.fields[1][2].sizePolicy().verticalPolicy(),
                        QSizePolicy.Policy.Fixed,
                    )
                    self.assertLessEqual(
                        panel.fields[1][2].height(),
                        panel.fields[1][2].sizeHint().height(),
                    )
                    self.assertLess(
                        panel.fields[1][2].height(),
                        panel.fields[1][3].height(),
                    )
                    self.assertIn(0, panel._vertically_centered_fields)
                    self.assertIn(1, panel._vertically_centered_fields)
                    self.assertIn(2, panel._vertically_centered_fields)
                    self.assertEqual(
                        panel._vertically_centered_fields,
                        set(range(8)),
                    )
                    self.assertEqual(
                        {
                            panel.fields[index][3].height()
                            for index in range(8)
                        },
                        {panel.fields[0][3].height()},
                    )
                    self.assertGreaterEqual(panel.fields[0][3].height(), 100)
                    self.assertLessEqual(panel.fields[0][3].height(), 110)
                    for button, tile in (
                        (copy_button, hash_tile),
                        (open_button, evidence_tile),
                        (copy_path_button, evidence_tile),
                    ):
                        self.assertGreaterEqual(
                            button.height(),
                            button.sizeHint().height(),
                        )
                        for ancestor in (
                            button.parentWidget(),
                            tile,
                            panel,
                            parent,
                        ):
                            self.assertTrue(
                                ancestor.contentsRect().contains(
                                    mapped_rect(button, ancestor)
                                ),
                                f"{button.objectName()} clipped by "
                                f"{ancestor.objectName() or type(ancestor).__name__}",
                            )
                        assert_button_border(button)

                    self.assertEqual(open_button.width(), copy_path_button.width())
                    self.assertEqual(open_button.height(), copy_path_button.height())
                    self.assertEqual(open_button.y(), copy_path_button.y())
                    evidence_title = panel.fields[7][0]
                    evidence_title_rect = mapped_rect(
                        evidence_title,
                        evidence_tile,
                    )
                    evidence_buttons_bottom = max(
                        mapped_rect(button, evidence_tile).bottom()
                        for button in (open_button, copy_path_button)
                    )
                    evidence_layout = evidence_tile.layout()
                    evidence_top_padding = (
                        evidence_title_rect.top()
                        - evidence_layout.contentsMargins().top()
                    )
                    evidence_bottom_padding = (
                        evidence_tile.height()
                        - evidence_layout.contentsMargins().bottom()
                        - evidence_buttons_bottom
                        - 1
                    )
                    self.assertLessEqual(
                        abs(evidence_top_padding - evidence_bottom_padding),
                        2,
                    )

                parent.resize(1366, 768)
                self.application.processEvents()
                self.application.processEvents()
                if self.application.primaryScreen().devicePixelRatio() == 1.0:
                    normal_image = copy_button.grab().toImage()
                    QTest.mouseMove(
                        copy_button,
                        copy_button.rect().center(),
                        10,
                    )
                    self.application.processEvents()
                    self.assertTrue(copy_button.underMouse())
                    hover_image = copy_button.grab().toImage()
                    self.assertNotEqual(normal_image, hover_image)
                    QTest.mousePress(
                        copy_button,
                        Qt.MouseButton.LeftButton,
                        pos=copy_button.rect().center(),
                    )
                    self.application.processEvents()
                    self.assertTrue(copy_button.isDown())
                    pressed_image = copy_button.grab().toImage()
                    self.assertNotEqual(hover_image, pressed_image)
                    with patch(
                        "GUI.ui.main_window.QTimer.singleShot",
                        side_effect=lambda delay, callback: scheduled.append(
                            (delay, callback)
                        ),
                    ):
                        QTest.mouseRelease(
                            copy_button,
                            Qt.MouseButton.LeftButton,
                            pos=copy_button.rect().center(),
                        )
                    self.assertEqual(
                        self.application.clipboard().text(),
                        first_digest,
                    )
                    self.assertEqual(copy_button.text(), "Copied")
                    self.assertEqual(scheduled[-1][0], 1500)
                    assert_button_border(copy_button)
                    self.assertGreaterEqual(
                        mapped_rect(displayed_hash, hash_tile).top()
                        - mapped_rect(copy_button, hash_tile).bottom()
                        - 1,
                        8,
                    )
                    self.assertLessEqual(
                        mapped_rect(displayed_hash, hash_tile).top()
                        - mapped_rect(copy_button, hash_tile).bottom()
                        - 1,
                        10,
                    )
                    scheduled[-1][1]()
                    self.assertEqual(copy_button.text(), "Copy")

                    for button in (open_button, copy_path_button):
                        normal_image = button.grab().toImage()
                        QTest.mouseMove(button, button.rect().center(), 10)
                        self.application.processEvents()
                        self.assertTrue(button.underMouse())
                        self.assertNotEqual(normal_image, button.grab().toImage())
                        QTest.mousePress(
                            button,
                            Qt.MouseButton.LeftButton,
                            pos=button.rect().center(),
                        )
                        self.application.processEvents()
                        self.assertTrue(button.isDown())
                        pressed_image = button.grab().toImage()
                        self.assertNotEqual(normal_image, pressed_image)
                        QTest.mouseRelease(
                            button,
                            Qt.MouseButton.LeftButton,
                            pos=button.rect().center(),
                        )
                        self.application.processEvents()
                    self.assertEqual(
                        evidence_action_spy.count(),
                        2 * (theme_index + 1),
                    )

            self.assertTrue(panel.fields[0][1].isVisible())
            self.assertFalse(panel.fields[3][1].isVisible())
            self.assertEqual(displayed_hash.accessibleName(), first_digest)

            second_digest = "CD" * 32
            panel.set_record(
                [
                    ("Artifact", "A07", "folder", "", 1),
                    ("Integrity Verification", "Verified", "check", "ready", 1),
                    ("Hash Algorithm", "SHA-256", "info", "", 1),
                    ("Recorded Hash", second_digest, "hash", "", 1),
                ]
            )
            self.assertEqual(
                displayed_hash.property("recordedHash"),
                second_digest,
            )
            self.assertEqual(displayed_hash.toolTip(), second_digest)
            self.assertTrue(displayed_hash.text().endswith("\u2026"))
            self.assertEqual(copy_button.property("recordedHash"), second_digest)
            self.assertEqual(copy_button.text(), "Copy")
            self.application.clipboard().setText("unchanged")
            MainWindow._copy_recorded_hash(parent, first_digest)
            self.assertEqual(self.application.clipboard().text(), "unchanged")
            with patch("GUI.ui.main_window.QTimer.singleShot"):
                QTest.mouseClick(copy_button, Qt.MouseButton.LeftButton)
            self.assertEqual(self.application.clipboard().text(), second_digest)

            panel.set_record(
                [
                    ("Artifact", "A07", "folder", "", 1),
                    ("Integrity Verification", "Verified", "check", "ready", 1),
                    ("Hash Algorithm", "SHA-256", "info", "", 1),
                    ("Recorded Hash", "Not recorded", "hash", "", 1),
                ]
            )
            self.assertFalse(copy_button.isEnabled())
            self.assertEqual(displayed_hash.property("recordedHash"), "")
            self.assertEqual(displayed_hash.toolTip(), "Not recorded")
            panel.set_record(
                [
                    ("Artifact", "A07", "folder", "", 1),
                    ("Integrity Verification", "Verified", "check", "ready", 1),
                    ("Hash Algorithm", "SHA-256", "info", "", 1),
                    ("Evidence Location", r"C:\evidence\sample.json", "folder", "", 1),
                ]
            )
            for field_index in (0, 1, 2):
                card_layout = panel.fields[field_index][3].layout()
                self.assertEqual(card_layout.spacing(), 4)
                self.assertFalse(
                    card_layout.alignment() & Qt.AlignmentFlag.AlignTop
                )
            self.assertFalse(panel._vertically_centered_fields)
        finally:
            parent.close()
            parent.deleteLater()
            self.application.processEvents()
            self.application.setStyleSheet("")
            self.application.setPalette(original_palette)
            self.application.setStyleSheet(original_stylesheet)

    def test_audit_details_stay_bound_to_their_event_after_sort_and_filter(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)
            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                PreferenceService(database),
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            try:
                audit.record(
                    "application.started",
                    details={"registry_entries": 50},
                )
                audit.record(
                    "case.opened",
                    details={"name": "AS Testing", "reference": "001101"},
                )
                audit.record(
                    "artifact.succeeded",
                    details={"artifact_id": "A26", "exit_code": 0},
                )
                window.stack.setCurrentWidget(window.pages["audit"])
                window.resize(1500, 900)
                window.show()
                window.refresh_audit()
                self.application.processEvents()

                events_by_id = {
                    str(event["event_id"]): event
                    for event, *_rest in window._visible_audit_events
                }
                self.assertEqual(len(events_by_id), 3)
                row_by_id = {
                    str(window.audit_table.item(row, 0).data(Qt.ItemDataRole.UserRole)): row
                    for row in range(window.audit_table.rowCount())
                }
                self.assertEqual(set(row_by_id), set(events_by_id))
                displayed = {
                    action: window.audit_table.item(row_by_id[str(event["event_id"])], 4).text()
                    for event in events_by_id.values()
                    for action in (str(event["action"]),)
                }
                self.assertIn("Registry Entries: 50", displayed["application.started"])
                self.assertIn("Name: AS Testing", displayed["case.opened"])
                self.assertIn("Reference: 001101", displayed["case.opened"])
                self.assertIn("Artifact ID: A26", displayed["artifact.succeeded"])
                self.assertIn("Exit code: 0", displayed["artifact.succeeded"])
                self.assertNotEqual(
                    displayed["application.started"],
                    displayed["case.opened"],
                )

                window.audit_table.sortItems(4, Qt.SortOrder.AscendingOrder)
                self.application.processEvents()
                selected_row = next(
                    row
                    for row in range(window.audit_table.rowCount())
                    if "A26" in window.audit_table.item(row, 4).text()
                )
                selected_id = str(
                    window.audit_table.item(selected_row, 0).data(
                        Qt.ItemDataRole.UserRole
                    )
                )
                window.audit_table.selectRow(selected_row)
                window.audit_table.setCurrentCell(selected_row, 0)
                window.copy_audit_event()
                self.assertEqual(
                    json.loads(self.application.clipboard().text())["event_id"],
                    selected_id,
                )
                selected_index = window.audit_table.model().index(selected_row, 4)
                self.assertEqual(
                    window.audit_table.expandable_delegate.full_text(
                        selected_index
                    ),
                    "Artifact ID: A26 · Exit code: 0",
                )

                window.audit_search.setText("A26")
                window.refresh_audit()
                self.application.processEvents()
                self.assertEqual(window.audit_table.rowCount(), 1)
                self.assertEqual(
                    window.audit_table.item(0, 4).text(),
                    "Artifact ID: A26 · Exit code: 0",
                )
            finally:
                window.close()

    def test_audit_details_format_only_targeted_collector_and_acquisition_events(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)
            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                PreferenceService(database),
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            events = (
                (
                    "artifact.succeeded",
                    {"artifact_id": "A87", "error": "", "exit_code": 0},
                    "Artifact ID: A87 · Exit code: 0",
                ),
                (
                    "artifact.succeeded",
                    {"artifact_id": "A86", "error": None, "exit_code": 0},
                    "Artifact ID: A86 · Exit code: 0",
                ),
                (
                    "artifact.succeeded",
                    {"artifact_id": "A85", "exit_code": 0},
                    "Artifact ID: A85 · Exit code: 0",
                ),
                (
                    "artifact.started",
                    {"artifact_id": "A93"},
                    "Artifact ID: A93",
                ),
                (
                    "artifact.partial",
                    {
                        "artifact_id": "A93",
                        "error": "Output files were retained. " + ("Diagnostic detail " * 25),
                        "exit_code": 2,
                    },
                    "Artifact ID: A93 · Exit code: 2 · Error: Output files were retained. "
                    + ("Diagnostic detail " * 25),
                ),
                (
                    "artifact.failed",
                    {"artifact_id": "A10", "error": "Collector failed", "exit_code": 1},
                    "Artifact ID: A10 · Exit code: 1 · Error: Collector failed",
                ),
                (
                    "acquisition.partial",
                    {
                        "error": "41 successful, 9 partial, 0 failed, 0 cancelled, 0 preflight blocked."
                    },
                    "41 successful, 9 partial, 0 failed, 0 cancelled, 0 preflight blocked.",
                ),
                (
                    "acquisition.succeeded",
                    {
                        "error": "50 successful, 0 partial, 0 failed, 0 cancelled, 0 preflight blocked."
                    },
                    "50 successful, 0 partial, 0 failed, 0 cancelled, 0 preflight blocked.",
                ),
                (
                    "acquisition.partial",
                    {"error": "Run failed due to an actual diagnostic."},
                    "Error: Run failed due to an actual diagnostic.",
                ),
            )
            try:
                for action, details, _expected in events:
                    audit.record(action, details=details)

                window.stack.setCurrentWidget(window.pages["audit"])
                window.resize(1500, 900)
                window.show()
                window.refresh_audit()
                self.application.processEvents()

                expected_by_event = {}
                for event, _reference, _title, _summary, _utc in window._visible_audit_events:
                    action = str(event["action"])
                    raw = str(event["details_json"])
                    decoded = json.loads(raw)
                    expected = next(
                        expected
                        for expected_action, fixture, expected in events
                        if expected_action == action
                        and all(decoded.get(key) == value for key, value in fixture.items())
                    )
                    expected_by_event[str(event["event_id"])] = (raw, expected)

                for row in range(window.audit_table.rowCount()):
                    item = window.audit_table.item(row, 0)
                    event_id = str(item.data(Qt.ItemDataRole.UserRole))
                    raw, expected = expected_by_event[event_id]
                    details_item = window.audit_table.item(row, 4)
                    self.assertEqual(details_item.text(), expected)
                    index = window.audit_table.model().index(row, 4)
                    self.assertEqual(
                        window.audit_table.expandable_delegate.full_text(index),
                        expected,
                    )
                    window.audit_table.selectRow(row)
                    window.audit_table.setCurrentCell(row, 0)
                    self.assertEqual(
                        json.loads(window._audit_text())["details_json"],
                        raw,
                    )
                self.assertEqual(window.audit_table.rowCount(), len(events))
            finally:
                window.close()

    def test_audit_completion_badges_are_structured_and_green_in_both_themes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            original_theme = preferences.get("theme")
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
                actions = (
                    ("artifact.succeeded", "info"),
                    ("acquisition.succeeded", "info"),
                    ("artifact.partial", "info"),
                    ("acquisition.partial", "error"),
                    ("artifact.failed", "error"),
                    ("acquisition.failed", "error"),
                    ("artifact.cancelled", "warning"),
                    ("application.warning", "warning"),
                    ("application.started", "info"),
                )
                for action, severity in actions:
                    audit.record(
                        action,
                        severity=severity,
                        details={
                            "message": f"{action} " + ("retained event details " * 20)
                        },
                    )

                window.stack.setCurrentWidget(window.pages["audit"])
                window.resize(1500, 900)
                window.show()
                window.refresh_audit()
                self.application.processEvents()

                row_by_action = {
                    str(event["action"]): row
                    for row, (event, _reference, _title, _summary, _utc)
                    in enumerate(window._visible_audit_events)
                }
                for action in ("artifact.succeeded", "acquisition.succeeded"):
                    item = window.audit_table.item(row_by_action[action], 1)
                    self.assertEqual(item.text(), "Successful")
                    self.assertEqual(item.data(Qt.UserRole + 1), "success")
                for action in ("artifact.partial", "acquisition.partial"):
                    item = window.audit_table.item(row_by_action[action], 1)
                    self.assertEqual(item.text(), "Partial")
                    self.assertEqual(item.data(Qt.UserRole + 1), "partial")
                for action in ("artifact.failed", "acquisition.failed"):
                    item = window.audit_table.item(row_by_action[action], 1)
                    self.assertEqual(item.text(), "Error")
                    self.assertEqual(item.data(Qt.UserRole + 1), "error")
                self.assertEqual(
                    window.audit_table.item(row_by_action["artifact.cancelled"], 1).text(),
                    "Warning",
                )
                self.assertEqual(
                    window.audit_table.item(row_by_action["application.started"], 1).text(),
                    "Info",
                )
                partial_item = window.audit_table.item(
                    row_by_action["acquisition.partial"],
                    1,
                )
                self.assertIn("Recorded severity: Error", partial_item.toolTip())

                for theme, color_index in (("light", 1), ("dark", 3)):
                    preferences.set("theme", theme)
                    window._apply_theme()
                    self.application.processEvents()
                    row = row_by_action["artifact.partial"]
                    rect = window.audit_table.visualRect(
                        window.audit_table.model().index(row, 1)
                    )
                    image = window.audit_table.viewport().grab().toImage()
                    sampled = image.pixelColor(rect.left() + 16, rect.center().y())
                    self.assertEqual(
                        sampled,
                        QColor(BADGE_COLORS["partial"][color_index]),
                        f"Partial badge did not render with its approved {theme} green.",
                    )
            finally:
                preferences.set("theme", str(original_theme))
                window._apply_theme()
                window.close()

    def test_case_record_details_render_separate_dynamic_acquisition_cards(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            case_service = CaseService(database, audit)
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                case_service,
                audit,
                PreferenceService(database),
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            try:
                populated_case = case_service.create(
                    "Stats fixture",
                    "CASE-STATS",
                    "GUI test",
                    "",
                    storage_parent,
                )
                empty_case = case_service.create(
                    "Stats empty fixture",
                    "CASE-EMPTY",
                    "GUI test",
                    "",
                    storage_parent,
                )
                completed_case = case_service.create(
                    "Stats completed fixture",
                    "CASE-COMPLETED",
                    "GUI test",
                    "",
                    storage_parent,
                )

                shared_output = temporary_path / "run-output-shared"
                (shared_output / "artifacts" / "A02 - Running Processes").mkdir(
                    parents=True
                )
                (shared_output / "artifacts" / "A02 - Running Processes"
                 / "Running Processes - Inventory.json").write_bytes(b"x" * 1024)
                other_output = temporary_path / "run-output-other"
                (other_output / "artifacts" / "A14 - Browser Artifacts").mkdir(
                    parents=True
                )
                (other_output / "artifacts" / "A14 - Browser Artifacts"
                 / "Browser Artifacts - Inventory.json").write_bytes(b"y" * 2048)
                empty_output = temporary_path / "run-output-empty"
                empty_output.mkdir()

                started = (
                    "2025-01-01T00:00:00+00:00",
                    "2025-01-02T00:00:00+00:00",
                    "2025-01-03T00:00:00+00:00",
                    "2025-01-04T00:00:00+00:00",
                )
                run_rows = (
                    ("run-success", "quick", "succeeded", shared_output, started[0]),
                    ("run-partial", "standard", "partial", shared_output, started[1]),
                    ("run-failed", "custom", "failed", other_output, started[2]),
                    ("run-cancelled", "custom", "cancelled", empty_output, started[3]),
                )
                with database.connect() as connection:
                    for run_id, profile, status, output_path, timestamp in run_rows:
                        connection.execute(
                            """INSERT INTO runs
                               (run_id, case_id, profile, selected_json, scheduled_json,
                                blocked_json, status, output_path, created_at, started_at)
                               VALUES (?, ?, ?, '[]', '[]', '[]', ?, ?, ?, ?)""",
                            (
                                run_id,
                                populated_case.case_id,
                                profile,
                                status,
                                str(output_path),
                                timestamp,
                                timestamp,
                            ),
                        )
                    connection.execute(
                        """INSERT INTO runs
                           (run_id, case_id, profile, selected_json, scheduled_json,
                            blocked_json, status, output_path, created_at, started_at)
                           VALUES ('run-completed', ?, 'standard', '[]', '[]', '[]',
                                   'completed', ?, ?, ?)""",
                        (
                            completed_case.case_id,
                            str(empty_output),
                            started[0],
                            started[0],
                        ),
                    )

                window.refresh_cases()
                populated_row = next(
                    row
                    for row in range(window.case_table.rowCount())
                    if window.case_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
                    == populated_case.case_id
                )
                window.case_table.selectRow(populated_row)
                window._update_case_buttons()
                visible_cards = {
                    title.text(): value.text()
                    for title, _icon, value, tile in window.case_record_details.fields
                    if not tile.isHidden()
                }
                self.assertEqual(
                    list(visible_cards),
                    [
                        "Total Acquisitions",
                        "Successful Acquisitions",
                        "Partial Acquisitions",
                        "Failed Acquisitions",
                        "Acquisition Profiles Used",
                        "Latest Acquisition",
                        "Latest Acquisition Outcome",
                        "Distinct Artifacts Collected",
                        "Total Recorded Evidence Size",
                    ],
                )
                self.assertEqual(visible_cards["Total Acquisitions"], "4")
                self.assertEqual(visible_cards["Successful Acquisitions"], "1")
                self.assertEqual(visible_cards["Partial Acquisitions"], "1")
                self.assertEqual(visible_cards["Failed Acquisitions"], "1")
                self.assertEqual(
                    visible_cards["Acquisition Profiles Used"],
                    "Quick, Standard, Custom",
                )
                self.assertIn("2025-01-04 00:00:00", visible_cards["Latest Acquisition"])
                self.assertEqual(visible_cards["Latest Acquisition Outcome"], "Cancelled")
                self.assertEqual(visible_cards["Distinct Artifacts Collected"], "2")
                self.assertEqual(visible_cards["Total Recorded Evidence Size"], "3.1 KB")
                populated_tiles = [
                    tile
                    for _, _, _, tile in window.case_record_details.fields
                    if not tile.isHidden()
                ]
                self.assertEqual(len(populated_tiles), 9)
                window.case_record_details.layout().activate()
                self.application.processEvents()
                self.assertTrue(all(
                    72 <= tile.height() <= 110
                    for tile in populated_tiles
                ))
                self.assertLessEqual(window.case_record_details.height(), 260)
                window.resize(1400, 900)
                self.application.processEvents()
                self.assertTrue(all(
                    72 <= tile.height() <= 110
                    for tile in populated_tiles
                ))

                empty_row = next(
                    row
                    for row in range(window.case_table.rowCount())
                    if window.case_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
                    == empty_case.case_id
                )
                window.case_table.selectRow(empty_row)
                window._update_case_buttons()
                empty_cards = {
                    title.text(): value.text()
                    for title, _icon, value, tile in window.case_record_details.fields
                    if not tile.isHidden()
                }
                self.assertEqual(empty_cards, {"Total Acquisitions": "0"})
                window.case_record_details.updateGeometry()
                window.case_record_details.layout().activate()
                self.application.processEvents()
                visible_tiles = [
                    tile
                    for _, _, _, tile in window.case_record_details.fields
                    if not tile.isHidden()
                ]
                self.assertEqual(len(visible_tiles), 1)
                self.assertLessEqual(visible_tiles[0].height(), 110)
                self.assertGreaterEqual(visible_tiles[0].height(), 72)
                self.assertLessEqual(window.case_record_details.height(), 180)

                completed_row = next(
                    row
                    for row in range(window.case_table.rowCount())
                    if window.case_table.item(row, 0).data(Qt.ItemDataRole.UserRole)
                    == completed_case.case_id
                )
                window.case_table.selectRow(completed_row)
                window._update_case_buttons()
                completed_cards = {
                    title.text(): value.text()
                    for title, _icon, value, tile in window.case_record_details.fields
                    if not tile.isHidden()
                }
                self.assertEqual(
                    completed_cards["Latest Acquisition Outcome"],
                    "Successful",
                )
                self.assertNotIn("Partial Acquisitions", completed_cards)
                self.assertNotIn("Failed Acquisitions", completed_cards)
                self.assertNotIn("Distinct Artifacts Collected", completed_cards)
                self.assertNotIn("Total Recorded Evidence Size", completed_cards)
            finally:
                window.close()

    def test_expandable_text_grid_toggles_rows_by_stable_identity(self) -> None:
        app = self.application
        table = ExpandableTextGrid(
            ["Record", "Details"],
            [1, 3],
            "tableExpandableTextTest",
            expandable_column=1,
            minimum_widths={0: 80, 1: 170},
        )
        table.resize(430, 260)
        table.setRowCount(3)
        full_text = (
            "A complete forensic event description that is intentionally long "
            "enough to wrap over several lines and test independent row expansion."
        )
        records = (
            ("RUN-B", full_text),
            ("RUN-A", "Short text"),
            ("RUN-C", full_text + " Additional text for a second expanded record."),
        )
        for row, (identity, text) in enumerate(records):
            table.setItem(row, 0, QTableWidgetItem(identity))
            item = QTableWidgetItem(text)
            item.setData(Qt.ItemDataRole.UserRole, identity)
            table.setItem(row, 1, item)
            table.set_full_text(row, 1, text)
        table.show()
        app.processEvents()
        table.setColumnWidth(1, 180)
        app.processEvents()
        double_clicks = QSignalSpy(table.itemDoubleClicked)

        short_index = table.model().index(1, 1)
        self.assertFalse(
            table.expandable_delegate.has_more(
                short_index,
                table.visualRect(short_index),
            )
        )

        first_index = table.model().index(0, 1)
        first_link = table.expandable_delegate.link_rect(
            table.visualRect(first_index),
            first_index,
        )
        self.assertTrue(first_link.isValid())
        initial_height = table.rowHeight(0)
        QTest.mouseClick(
            table.viewport(),
            Qt.MouseButton.LeftButton,
            pos=first_link.center(),
        )
        app.processEvents()
        self.assertIn("RUN-B", table.expandable_delegate.expanded_ids)
        self.assertGreater(table.rowHeight(0), initial_height)
        self.assertEqual(table.expandable_delegate.full_text(first_index), full_text)
        self.assertGreaterEqual(
            table.visualRect(table.model().index(1, 1)).top(),
            table.visualRect(first_index).bottom(),
        )

        second_index = table.model().index(2, 1)
        second_link = table.expandable_delegate.link_rect(
            table.visualRect(second_index),
            second_index,
        )
        QTest.mouseClick(
            table.viewport(),
            Qt.MouseButton.LeftButton,
            pos=second_link.center(),
        )
        app.processEvents()
        self.assertEqual(
            table.expandable_delegate.expanded_ids,
            {"RUN-B", "RUN-C"},
        )

        table.sortItems(0, Qt.SortOrder.AscendingOrder)
        app.processEvents()
        table.refresh_expanded_rows()
        self.assertEqual(
            table.expandable_delegate.expanded_ids,
            {"RUN-B", "RUN-C"},
        )
        expanded_height = table.rowHeight(1)
        table.setColumnWidth(1, 140)
        app.processEvents()
        self.assertGreater(table.rowHeight(1), expanded_height)

        run_b_row = next(
            row
            for row in range(table.rowCount())
            if table.item(row, 0).text() == "RUN-B"
        )
        run_b_index = table.model().index(run_b_row, 1)
        less_link = table.expandable_delegate.link_rect(
            table.visualRect(run_b_index),
            run_b_index,
        )
        QTest.mouseClick(
            table.viewport(),
            Qt.MouseButton.LeftButton,
            pos=less_link.center(),
        )
        app.processEvents()
        self.assertNotIn("RUN-B", table.expandable_delegate.expanded_ids)
        self.assertIn("RUN-C", table.expandable_delegate.expanded_ids)
        run_c_row = next(
            row
            for row in range(table.rowCount())
            if table.item(row, 0).text() == "RUN-C"
        )
        run_c_index = table.model().index(run_c_row, 1)
        run_c_link = table.expandable_delegate.link_rect(
            table.visualRect(run_c_index),
            run_c_index,
        )
        QTest.mouseDClick(
            table.viewport(),
            Qt.MouseButton.LeftButton,
            pos=run_c_link.center(),
        )
        app.processEvents()
        self.assertEqual(double_clicks.count(), 0)
        table.close()

    def test_history_outcomes_expand_in_place_and_survive_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            storage_parent = temporary_path / "cases"
            storage_parent.mkdir()
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            case_service = CaseService(database, audit)
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                case_service,
                audit,
                PreferenceService(database),
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            try:
                case = case_service.create(
                    "History expansion fixture",
                    "CASE-HISTORY",
                    "GUI test",
                    "",
                    storage_parent,
                )
                run_id = "history-expansion-fixture-run"
                output_path = temporary_path / "history-output"
                output_path.mkdir()
                timestamp = "2025-01-01T00:00:00+00:00"
                statuses = (
                    ["succeeded"] * 31
                    + ["partial"] * 8
                    + ["failed"] * 7
                    + ["preflight_blocked"]
                    + ["cancelled"] * 2
                    + ["queued"]
                )
                with database.connect() as connection:
                    connection.execute(
                        """INSERT INTO runs
                           (run_id, case_id, profile, selected_json, scheduled_json,
                            blocked_json, status, output_path, created_at, started_at)
                           VALUES (?, ?, 'quick', '[]', '[]', '[]', 'cancelled', ?, ?, ?)""",
                        (run_id, case.case_id, str(output_path), timestamp, timestamp),
                    )
                    for sequence, status in enumerate(statuses):
                        artifact = registry.artifacts[sequence]
                        connection.execute(
                            """INSERT INTO run_jobs
                               (run_id, artifact_id, artifact_name, sequence, status)
                               VALUES (?, ?, ?, ?, ?)""",
                            (run_id, artifact.artifact_id, artifact.name, sequence, status),
                        )

                window.stack.setCurrentWidget(window.pages["history"])
                window.resize(1250, 900)
                window.show()
                self.application.processEvents()
                window.refresh_history()
                window.history_table.setColumnWidth(5, 245)
                self.application.processEvents()

                self.assertEqual(window.history_table.rowCount(), 1)
                self.assertGreater(window.history_table.height(), 450)
                self.assertGreater(window.history_table.maximumHeight(), 300)
                self.assertFalse(hasattr(window, "history_record_details"))
                outcomes_index = window.history_table.model().index(0, 5)
                full_outcomes = window.history_table.item(0, 5).text()
                self.assertEqual(
                    full_outcomes,
                    "31 successful · 8 partial · 7 failed · 1 blocked · 2 cancelled · 1 skipped",
                )
                outcomes_link = window.history_table.expandable_delegate.link_rect(
                    window.history_table.visualRect(outcomes_index),
                    outcomes_index,
                )
                self.assertTrue(outcomes_link.isValid())
                original_height = window.history_table.rowHeight(0)
                QTest.mouseClick(
                    window.history_table.viewport(),
                    Qt.MouseButton.LeftButton,
                    pos=outcomes_link.center(),
                )
                self.application.processEvents()
                self.assertIn(
                    run_id,
                    window.history_table.expandable_delegate.expanded_ids,
                )
                self.assertGreater(window.history_table.rowHeight(0), original_height)
                self.assertEqual(window._selected_history_run_id(), run_id)
                self.assertEqual(
                    window.history_table.expandable_delegate.full_text(
                        window.history_table.model().index(0, 5)
                    ),
                    full_outcomes,
                )

                window.history_search.setText("History expansion fixture")
                QTest.qWait(220)
                self.assertIn(
                    run_id,
                    window.history_table.expandable_delegate.expanded_ids,
                )
                self.assertGreater(window.history_table.rowHeight(0), original_height)

                outcomes_index = window.history_table.model().index(0, 5)
                less_link = window.history_table.expandable_delegate.link_rect(
                    window.history_table.visualRect(outcomes_index),
                    outcomes_index,
                )
                QTest.mouseClick(
                    window.history_table.viewport(),
                    Qt.MouseButton.LeftButton,
                    pos=less_link.center(),
                )
                self.application.processEvents()
                self.assertNotIn(
                    run_id,
                    window.history_table.expandable_delegate.expanded_ids,
                )
                self.assertEqual(window.history_table.rowHeight(0), original_height)

                window.resize(900, 900)
                self.application.processEvents()
                window.history_table.setRowCount(61)
                for row in range(61):
                    for column in range(window.history_table.columnCount()):
                        window.history_table.setItem(
                            row,
                            column,
                            QTableWidgetItem(
                                "Prerequisites Collected"
                                if row == 60 and column == 2
                                else "Successful"
                                if column == 2
                                else f"record-{row}"
                            ),
                        )
                window.history_table.fit()
                required_status_width = (
                    window.history_table.fontMetrics().horizontalAdvance(
                        "Prerequisites Collected"
                    )
                    + 36
                )
                self.assertGreaterEqual(
                    window.history_table.columnWidth(2),
                    required_status_width,
                )
                self.assertGreater(
                    window.history_table.horizontalScrollBar().maximum(),
                    0,
                )
                window.history_table.horizontalScrollBar().setValue(
                    window.history_table.horizontalScrollBar().maximum()
                )
                self.assertEqual(
                    window.history_table.horizontalScrollBar().value(),
                    window.history_table.horizontalScrollBar().maximum(),
                )
            finally:
                window.close()

    def test_output_groups_expand_search_and_use_decimal_sizes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            app_data = temporary_path / "local" / "CustosForensicSuite"
            app_data.mkdir(parents=True)

            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(app_data / "metadata.sqlite3")
            audit = AuditService(database)
            window = MainWindow(
                PROJECT_ROOT,
                database,
                registry,
                CaseService(database, audit),
                audit,
                PreferenceService(database),
                AcquisitionService(database, audit, registry),
                OutputDiscoveryService(database, registry),
                ReadinessService(PROJECT_ROOT, registry),
            )
            window._resource_timer.stop()
            try:
                window.stack.setCurrentWidget(window.pages["outputs"])
                window.resize(1366, 768)
                window.show()
                self.application.processEvents()
                run_path = temporary_path / "acquisitions" / "RUN-fixture-run"
                report_folder = run_path / "A02 - Running Processes"
                report_folder.mkdir(parents=True)
                report = report_folder / "processes_inventory.json"
                report.write_text("{}", encoding="utf-8")
                missing_report = report_folder / "missing_unrelated.json"
                evidence_directory = report_folder / "Nested Evidence Ω"
                evidence_directory.mkdir()
                nested_report = evidence_directory / "nested_inventory.json"
                nested_report.write_text("{}", encoding="utf-8")
                ram_folder = run_path / "A01 - RAM"
                ram_folder.mkdir()
                ram_image = ram_folder / "RAM Image.raw"
                ram_image.write_bytes(b"")
                registry_folder = run_path / "A08 - Registry Hives"
                event_folder = run_path / "A09 - Windows Event Logs"
                defender_folder = run_path / "A26 - Windows Defender Logs"
                registry_folder.mkdir(parents=True)
                event_folder.mkdir(parents=True)
                defender_folder.mkdir(parents=True)
                registry_report = registry_folder / "A08_registry_hives_manifest.json"
                event_report = event_folder / "A09_windows_event_logs_exports.json"
                defender_report = defender_folder / "Windows Defender Logs.json"
                registry_report.write_text("{}", encoding="utf-8")
                event_report.write_text("{}", encoding="utf-8")
                defender_report.write_text("{}", encoding="utf-8")
                now = datetime.now(timezone.utc).isoformat()
                with database.transaction() as connection:
                    connection.execute(
                        """INSERT INTO cases
                           (case_id, name, reference, examiner, description, status,
                            storage_path, created_at, updated_at)
                           VALUES (?, ?, ?, ?, '', 'open', ?, ?, ?)""",
                        (
                            "fixture-case",
                            "Fixture case",
                            "FIXTURE",
                            "Examiner",
                            str(temporary_path / "cases"),
                            now,
                            now,
                        ),
                    )
                    connection.execute(
                        """INSERT INTO runs
                           (run_id, case_id, profile, selected_json, scheduled_json,
                            blocked_json, status, output_path, created_at, started_at)
                           VALUES (?, ?, 'Standard', '[]', '[]', '[]', 'succeeded', ?, ?, ?)""",
                        (
                            "fixture-run",
                            "fixture-case",
                            str(run_path),
                            now,
                            now,
                        ),
                    )
                window.output_case_combo.blockSignals(True)
                window.output_run_combo.blockSignals(True)
                window.output_case_combo.clear()
                window.output_case_combo.addItem("Fixture case", "fixture-case")
                window.output_run_combo.clear()
                window.output_run_combo.addItem("Fixture run", "fixture-run")
                window.output_case_combo.blockSignals(False)
                window.output_run_combo.blockSignals(False)
                window._selected_run_path = lambda: run_path
                window._listing_key = ("fixture-case", "fixture-run")
                window._listing_summary = "Run status: Succeeded."
                window._outputs_ready(
                    [
                        OutputFile(
                            ram_image,
                            0,
                            0,
                            artifact_id="A01",
                            artifact_name="RAM",
                            status="available",
                            acquisition_status="succeeded",
                        ),
                        OutputFile(
                            report,
                            27000,
                            0,
                            artifact_id="A02",
                            artifact_name="Running Processes",
                            status="available",
                            acquisition_status="succeeded",
                        ),
                        OutputFile(
                            missing_report,
                            0,
                            0,
                            artifact_id="A02",
                            artifact_name="Running Processes",
                            status="unavailable",
                            acquisition_status="succeeded",
                            error_text="Recorded output file is missing.",
                        ),
                        OutputFile(
                            evidence_directory,
                            0,
                            0,
                            artifact_id="A02",
                            artifact_name="Running Processes",
                            status="available",
                            is_directory=True,
                        ),
                        OutputFile(
                            nested_report,
                            2,
                            0,
                            artifact_id="A02",
                            artifact_name="Running Processes",
                            status="available",
                            acquisition_status="succeeded",
                        ),
                        OutputFile(
                            registry_report.resolve(),
                            2,
                            0,
                            artifact_id="A08",
                            artifact_name="Registry Hives",
                            display_label=(
                                "A08 · Registry Hives — Registry Hives - Manifest.json"
                            ),
                            acquisition_status="succeeded",
                        ),
                        OutputFile(
                            event_report.resolve(),
                            2,
                            0,
                            artifact_id="A09",
                            artifact_name="Windows Event Logs",
                            display_label=(
                                "A09 · Windows Event Logs — Windows Event Logs - Exports.json"
                            ),
                            acquisition_status="succeeded",
                        ),
                        OutputFile(
                            defender_report.resolve(),
                            2,
                            0,
                            artifact_id="A26",
                            artifact_name="Windows Defender Logs",
                            acquisition_status="succeeded",
                        ),
                    ],
                    "",
                )
                self.application.processEvents()

                groups = {
                    window.output_table.topLevelItem(index).text(0):
                    window.output_table.topLevelItem(index)
                    for index in range(window.output_table.topLevelItemCount())
                }
                self.assertEqual(
                    set(groups),
                    {"A01", "A02", "A08", "A09", "A26"},
                )
                self.assertEqual(window.output_table.topLevelItemCount(), 5)
                self.assertGreater(window.output_table.height(), 300)
                self.assertGreater(
                    window.output_table.height(),
                    window.output_record_details.height(),
                )
                self.assertGreaterEqual(
                    window.output_table.height()
                    / (
                        window.output_table.height()
                        + window.output_record_details.height()
                    ),
                    0.65,
                )
                for artifact_id, display_name, original_name in (
                    ("A08", "Registry Hives - Manifest.json", registry_report.name),
                    ("A09", "Windows Event Logs - Exports.json", event_report.name),
                ):
                    window._populate_output_children(groups[artifact_id])
                    child = groups[artifact_id].child(0)
                    self.assertEqual(child.text(1), display_name)
                    self.assertIn(f"File: {original_name}", child.toolTip(1))

                parent = groups["A02"]
                self.assertEqual(parent.text(0), "A02")
                self.assertEqual(
                    parent.text(3),
                    "27.0 KB",
                    f"A02 entries: "
                    f"{[(item.path.name, item.size, item.status) for item in window._output_groups[('fixture-run', 'A02')]]}",
                )
                self.assertNotIn("incomplete", parent.text(3).casefold())
                self.assertIn("Known size subtotal: 27.0 KB", parent.toolTip(3))
                self.assertIn("unavailable for 2 recorded entries", parent.toolTip(3))
                self.assertFalse(parent.isExpanded())
                self.assertFalse(parent.icon(0).isNull())
                window._output_item_clicked(parent, 0)
                self.assertTrue(parent.isExpanded())
                report_child = next(
                    parent.child(index)
                    for index in range(parent.childCount())
                    if parent.child(index).text(1) == report.name
                )
                self.assertEqual(
                    window.output_table.sizeHintForRow(
                        window.output_table.indexOfTopLevelItem(parent)
                    ),
                    window.output_table.parent_row_height,
                )
                self.assertEqual(
                    report_child.sizeHint(0).height(),
                    window.output_table.child_row_height,
                )
                window.output_table.setCurrentItem(report_child)
                window._show_output_details()
                evidence_buttons = {
                    button.objectName(): button
                    for button in window.output_record_details.findChildren(QPushButton)
                    if button.objectName()
                    in {"btnOpenEvidenceFolder", "btnCopyEvidencePath"}
                }
                self.assertEqual(
                    set(evidence_buttons),
                    {"btnOpenEvidenceFolder", "btnCopyEvidencePath"},
                )
                self.assertEqual(
                    len(
                        [
                            button
                            for button in window.output_record_details.findChildren(
                                QPushButton
                            )
                            if button.objectName().startswith(
                                ("btnOpenEvidence", "btnCopyEvidence")
                            )
                        ]
                    ),
                    2,
                )
                open_button = evidence_buttons["btnOpenEvidenceFolder"]
                copy_button = evidence_buttons["btnCopyEvidencePath"]
                self.assertEqual(open_button.text(), "Open folder")
                self.assertEqual(copy_button.text(), "Copy path")
                self.assertTrue(
                    open_button.isEnabled(),
                    f"recorded evidence path was not resolved: "
                    f"{window.output_record_details._evidence_location_path}",
                )
                self.application.processEvents()
                self.assertEqual(open_button.height(), copy_button.height())
                self.assertEqual(open_button.width(), copy_button.width())
                self.assertEqual(open_button.y(), copy_button.y())
                evidence_value = next(
                    value
                    for title, _mark, value, _tile in window.output_record_details.fields
                    if title.text() == "Evidence Location"
                )
                self.assertEqual(evidence_value.text(), "")
                self.assertEqual(evidence_value.toolTip(), "")
                evidence_action_spy = QSignalSpy(
                    window.output_record_details.evidencePathAction
                )
                clicked_spy = QSignalSpy(open_button.clicked)
                with patch(
                    "GUI.ui.main_window.QDesktopServices.openUrl",
                    return_value=True,
                ) as open_url, patch(
                    "GUI.ui.main_window.QProcess.startDetached",
                ) as start_explorer:
                    open_button.click()
                self.assertEqual(
                    clicked_spy.count(),
                    1,
                    f"evidence button did not click; enabled={open_button.isEnabled()}, "
                    f"visible={open_button.isVisible()}",
                )
                self.assertEqual(
                    evidence_action_spy.count(),
                    1,
                    f"evidence path action was not emitted; "
                    f"path={window.output_record_details._evidence_location_path!r}",
                )
                self.assertEqual(open_url.call_count, 1)
                self.assertEqual(
                    Path(open_url.call_args.args[0].toLocalFile()),
                    report_folder.resolve(),
                )
                start_explorer.assert_not_called()
                copy_button.click()
                self.assertEqual(
                    self.application.clipboard().text(),
                    str(report.resolve()),
                )
                self.assertEqual(copy_button.text(), "Copied")
                copy_button.click()
                self.assertEqual(
                    self.application.clipboard().text(),
                    str(report.resolve()),
                )
                self.assertEqual(copy_button.text(), "Copied")
                window.output_table.setCurrentItem(parent)
                window._show_output_details()
                parent_open_button = window.output_record_details.findChild(
                    QPushButton,
                    "btnOpenEvidenceFolder",
                )
                with patch(
                    "GUI.ui.main_window.QDesktopServices.openUrl",
                    return_value=True,
                ) as open_directory:
                    parent_open_button.click()
                self.assertEqual(
                    Path(open_directory.call_args.args[0].toLocalFile()),
                    report_folder.resolve(),
                )
                parent_copy_button = window.output_record_details.findChild(
                    QPushButton,
                    "btnCopyEvidencePath",
                )
                self.assertEqual(parent_copy_button.text(), "Copy path")
                parent_copy_button.click()
                self.assertEqual(
                    self.application.clipboard().text(),
                    str(report_folder.resolve()),
                )
                self.assertEqual(parent_copy_button.text(), "Copied")
                registry_parent = groups["A08"]
                registry_child = registry_parent.child(0)
                window.output_table.setCurrentItem(registry_child)
                window._show_output_details()
                registry_copy_button = window.output_record_details.findChild(
                    QPushButton,
                    "btnCopyEvidencePath",
                )
                registry_copy_button.click()
                self.assertEqual(
                    self.application.clipboard().text(),
                    str(registry_report.resolve()),
                )
                registry_open_button = window.output_record_details.findChild(
                    QPushButton,
                    "btnOpenEvidenceFolder",
                )
                with patch(
                    "GUI.ui.main_window.QDesktopServices.openUrl",
                    return_value=True,
                ) as open_registry_folder:
                    registry_open_button.click()
                self.assertEqual(
                    Path(open_registry_folder.call_args.args[0].toLocalFile()),
                    registry_folder.resolve(),
                )
                window._populate_output_children(groups["A01"])
                window._populate_output_children(groups["A26"])
                event_child = groups["A09"].child(0)
                window.output_table.setCurrentItem(event_child)
                window._show_output_details()
                with patch(
                    "GUI.ui.main_window.QDesktopServices.openUrl",
                    return_value=True,
                ) as open_event_folder:
                    window.output_record_details.findChild(
                        QPushButton,
                        "btnOpenEvidenceFolder",
                    ).click()
                self.assertEqual(
                    Path(open_event_folder.call_args.args[0].toLocalFile()),
                    event_folder.resolve(),
                )
                ram_child = groups["A01"].child(0)
                window.output_table.setCurrentItem(ram_child)
                window._show_output_details()
                ram_copy_button = window.output_record_details.findChild(
                    QPushButton,
                    "btnCopyEvidencePath",
                )
                ram_copy_button.click()
                self.assertEqual(
                    self.application.clipboard().text(),
                    str(ram_image.resolve()),
                )
                with patch(
                    "GUI.ui.main_window.QDesktopServices.openUrl",
                    return_value=True,
                ) as open_ram_folder:
                    window.output_record_details.findChild(
                        QPushButton,
                        "btnOpenEvidenceFolder",
                    ).click()
                self.assertEqual(
                    Path(open_ram_folder.call_args.args[0].toLocalFile()),
                    ram_folder.resolve(),
                )
                defender_child = groups["A26"].child(0)
                window.output_table.setCurrentItem(defender_child)
                window._show_output_details()
                defender_copy_button = window.output_record_details.findChild(
                    QPushButton,
                    "btnCopyEvidencePath",
                )
                defender_copy_button.click()
                self.assertEqual(
                    self.application.clipboard().text(),
                    str(defender_report.resolve()),
                )
                with patch(
                    "GUI.ui.main_window.QDesktopServices.openUrl",
                    return_value=True,
                ) as open_defender_folder:
                    window.output_record_details.findChild(
                        QPushButton,
                        "btnOpenEvidenceFolder",
                    ).click()
                self.assertEqual(
                    Path(open_defender_folder.call_args.args[0].toLocalFile()),
                    defender_folder.resolve(),
                )
                missing_child = next(
                    parent.child(index)
                    for index in range(parent.childCount())
                    if parent.child(index).text(1) == missing_report.name
                )
                window.output_table.setCurrentItem(missing_child)
                window._show_output_details()
                self.assertFalse(
                    window.output_record_details.findChild(
                        QPushButton,
                        "btnOpenEvidenceFolder",
                    ).isEnabled()
                )
                self.assertFalse(
                    window.output_record_details.findChild(
                        QPushButton,
                        "btnCopyEvidencePath",
                    ).isEnabled()
                )
                directory_child = next(
                    parent.child(index)
                    for index in range(parent.childCount())
                    if parent.child(index).text(1) == evidence_directory.name
                )
                window.output_table.setCurrentItem(directory_child)
                window._show_output_details()
                directory_copy_button = window.output_record_details.findChild(
                    QPushButton,
                    "btnCopyEvidencePath",
                )
                self.assertTrue(directory_copy_button.isEnabled())
                directory_copy_button.click()
                self.assertEqual(
                    self.application.clipboard().text(),
                    str(evidence_directory.resolve()),
                )
                with patch(
                    "GUI.ui.main_window.QDesktopServices.openUrl",
                    return_value=True,
                ) as open_selected_directory:
                    window.output_record_details.findChild(
                        QPushButton,
                        "btnOpenEvidenceFolder",
                    ).click()
                self.assertEqual(
                    Path(open_selected_directory.call_args.args[0].toLocalFile()),
                    evidence_directory.resolve(),
                )
                self.assertEqual(
                    window.output_record_details.findChild(
                        QPushButton,
                        "btnCopyEvidencePath",
                    ).text(),
                    "Copied",
                )
                nested_child = next(
                    parent.child(index)
                    for index in range(parent.childCount())
                    if parent.child(index).text(1) == nested_report.name
                )
                window.output_table.setCurrentItem(nested_child)
                window._show_output_details()
                nested_copy_button = window.output_record_details.findChild(
                    QPushButton,
                    "btnCopyEvidencePath",
                )
                nested_copy_button.click()
                self.assertEqual(
                    self.application.clipboard().text(),
                    str(nested_report.resolve()),
                )
                with patch(
                    "GUI.ui.main_window.QDesktopServices.openUrl",
                    return_value=True,
                ) as open_nested_folder:
                    window.output_record_details.findChild(
                        QPushButton,
                        "btnOpenEvidenceFolder",
                    ).click()
                self.assertEqual(
                    Path(open_nested_folder.call_args.args[0].toLocalFile()),
                    evidence_directory.resolve(),
                )
                window.output_search.setText("processes_inventory")
                QTest.qWait(220)
                parent = window.output_table.topLevelItem(0)
                self.assertEqual(window.output_table.topLevelItemCount(), 1)
                self.assertTrue(parent.isExpanded())
                self.assertEqual(parent.child(0).text(1), report.name)
            finally:
                window.close()
                self.application.processEvents()
                self.assertGreater(window.audit_table.height(), 450)
                window.deleteLater()
                self.application.sendPostedEvents(
                    None,
                    QEvent.Type.DeferredDelete,
                )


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
            case_service = CaseService(database, audit)
            acquisition = AcquisitionService(database, audit, registry)
            output_discovery = OutputDiscoveryService(database, registry)
            readiness = ReadinessService(PROJECT_ROOT, registry)

            def create_window() -> MainWindow:
                created = MainWindow(
                    PROJECT_ROOT,
                    database,
                    registry,
                    case_service,
                    audit,
                    preferences,
                    acquisition,
                    output_discovery,
                    readiness,
                )
                created._resource_timer.stop()
                return created

            window = create_window()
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

                window.close()
                resolutions = (
                    (1366, 768, True),
                    (1600, 900, True),
                    (1920, 1080, False),
                )
                for index, (width, height, vertical_scroll_expected) in enumerate(
                    resolutions
                ):
                    window = create_window()
                    window._set_active_case(case)
                    try:
                        window.resize(width, height)
                        window.show()
                        window.navigate("monitor")
                        window.refresh_monitor(layout.run_id)
                        QTest.qWait(20)

                        self.assertEqual((window.width(), window.height()), (width, height))
                        self.assertIn(
                            "Acquisition finished with failures",
                            window.monitor_status.text(),
                        )
                        self.assertIn(
                            "1 selected artifact(s) blocked before execution",
                            window.monitor_status.text(),
                        )
                        self.assertNotIn("Traceback", window.monitor_status.text())
                        self.assertEqual(window.monitor_status.toolTip(), summary)
                        scroll = window.monitor_scroll
                        self.assertEqual(
                            scroll.horizontalScrollBarPolicy(),
                            Qt.ScrollBarPolicy.ScrollBarAlwaysOff,
                        )
                        self.assertLessEqual(
                            scroll.widget().width(),
                            scroll.viewport().width(),
                        )
                        self.assertEqual(scroll.horizontalScrollBar().maximum(), 0)
                        vertical = scroll.verticalScrollBar()
                        if vertical_scroll_expected:
                            self.assertGreater(vertical.maximum(), 0)
                            for target in (
                                window.monitor_status,
                                window.monitor_current_detail,
                                window.monitor_plots,
                                window.monitor_table,
                            ):
                                scroll.ensureWidgetVisible(target)
                                self.application.processEvents()
                                target_top = target.mapTo(
                                    scroll.viewport(), QPoint(0, 0)
                                ).y()
                                self.assertLess(target_top, scroll.viewport().height())
                                self.assertGreater(
                                    target_top + target.height(), 0
                                )
                            vertical.setValue(vertical.maximum())
                            self.application.processEvents()
                            content_bottom = scroll.widget().mapTo(
                                scroll.viewport(),
                                QPoint(0, scroll.widget().height()),
                            ).y()
                            self.assertLessEqual(
                                content_bottom, scroll.viewport().height()
                            )
                        else:
                            self.assertEqual(vertical.maximum(), 0)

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
                        self.assertEqual(
                            window.monitor_scroll.horizontalScrollBar().maximum(),
                            0,
                        )
                        if vertical_scroll_expected:
                            self.assertGreater(
                                window.monitor_scroll.verticalScrollBar().maximum(),
                                0,
                            )
                        else:
                            self.assertEqual(
                                window.monitor_scroll.verticalScrollBar().maximum(),
                                0,
                            )
                    finally:
                        if index < len(resolutions) - 1:
                            window.close()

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
