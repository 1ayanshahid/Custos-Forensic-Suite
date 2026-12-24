import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPointF, Qt, QTimer
from PySide6.QtGui import QMouseEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QDialogButtonBox,
    QLabel,
    QLineEdit,
    QVBoxLayout,
    QWidget,
)

from GUI.services.acquisition import AcquisitionService
from GUI.services.core import (
    ArtifactRegistry,
    AuditService,
    CaseService,
    Database,
    PreferenceService,
)
from GUI.services.outputs import OutputDiscoveryService
from GUI.services.readiness import ReadinessService
from GUI.ui.components import StatusBadge, NotificationToast
from GUI.ui.inspection import FileInspection
from GUI.ui.main_window import AcquisitionPlanDialog, MainWindow
from GUI.ui.studio_pages import MonitorActivityResizeHandle, OutcomeDonut
from GUI.ui.studio_widgets import button
from GUI.ui.prerequisite_dialog import PrerequisiteReviewDialog


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = PROJECT_ROOT / "GUI" / "integrations" / "registry" / "artifacts.yaml"


class GuiFinalMinorCorrectionsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.app = QApplication.instance() or QApplication([])

    def test_find_page_shortcut_is_ctrl_f_and_button_still_opens_palette(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            storage = temporary_path / "storage"
            storage.mkdir()
            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(temporary_path / "metadata.sqlite3")
            audit = AuditService(database)
            preferences = PreferenceService(database)
            preferences.set("storage_parent", str(storage))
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
            window.show()
            window.activateWindow()
            window.setFocus()
            self.app.processEvents()

            try:
                shortcut_sequences = [shortcut.key().toString() for shortcut in window._shortcuts]
                self.assertEqual(shortcut_sequences.count("Ctrl+F"), 1)
                self.assertNotIn("Ctrl+K", shortcut_sequences)
                self.assertIn("Ctrl+F", window.command_button.text())
                self.assertIn("Ctrl+F", window.command_button.toolTip())

                def open_and_close_palette(trigger) -> list[str]:
                    placeholders: list[str] = []

                    def close_palette() -> None:
                        dialog = self.app.activeModalWidget()
                        if isinstance(dialog, QDialog):
                            query = dialog.findChild(QLineEdit)
                            if query is not None:
                                placeholders.append(query.placeholderText())
                            dialog.reject()

                    QTimer.singleShot(0, close_palette)
                    trigger()
                    self.app.processEvents()
                    return placeholders

                self.assertEqual(
                    open_and_close_palette(
                        lambda: QTest.keyClick(
                            window, Qt.Key.Key_F, Qt.KeyboardModifier.ControlModifier
                        )
                    ),
                    ["Type an action or page name"],
                )
                self.assertEqual(
                    open_and_close_palette(
                        lambda: QTest.keyClick(
                            window, Qt.Key.Key_K, Qt.KeyboardModifier.ControlModifier
                        )
                    ),
                    [],
                )
                self.assertEqual(
                    open_and_close_palette(window.command_button.click),
                    ["Type an action or page name"],
                )

                inspection = FileInspection(
                    window,
                    SimpleNamespace(path=temporary_path / "sample.txt"),
                    "searchable file content",
                )
                inspection.show()
                self.app.processEvents()
                QTest.keyClick(
                    inspection, Qt.Key.Key_F, Qt.KeyboardModifier.ControlModifier
                )
                self.assertTrue(inspection.find.hasFocus())
                inspection.close()
            finally:
                window.close()
                window.deleteLater()
                self.app.processEvents()

    def test_prerequisite_status_badge_has_complete_required_width(self) -> None:
        badge = StatusBadge("Prerequisite required", "warning")
        metrics = badge.fontMetrics()
        self.assertGreaterEqual(
            badge.sizeHint().width(),
            metrics.horizontalAdvance("Prerequisite required") + 28,
        )
        badge.deleteLater()

    def test_cancelled_and_skipped_chart_colors_are_distinct(self) -> None:
        self.assertEqual(OutcomeDonut.COLORS["Cancelled"], "#64748B")
        self.assertEqual(OutcomeDonut.COLORS["Skipped"], "#7C3AED")
        self.assertNotEqual(
            OutcomeDonut.COLORS["Cancelled"],
            OutcomeDonut.COLORS["Skipped"],
        )

    def test_secondary_button_role_exists_for_filled_buttons(self) -> None:
        widget = button("Keep plan")
        self.assertEqual(widget.property("buttonRole"), "secondary")
        widget.deleteLater()

    def test_prerequisite_dialog_contains_main_heading(self) -> None:
        parent = QWidget()
        dialog = PrerequisiteReviewDialog(
            parent,
            "PREREQUISITE SUMMARY\nCase: 110 / Synthetic\n",
            "Prerequisite jobs can run.",
            can_collect=True,
        )
        heading_labels = [label.text() for label in dialog.findChildren(QLabel)]
        self.assertIn("Review prerequisites", heading_labels)
        dialog.deleteLater()
        parent.deleteLater()

    def test_acquisition_dialog_actions_receive_primary_and_secondary_roles(self) -> None:
        parent = QWidget()
        dialog = AcquisitionPlanDialog(
            parent,
            "Acquisition plan",
            "",
            "Synthetic review details",
            confirmation=False,
        )
        dialog.offer_action("Start Acquisition", "start", hide_keep_plan=True)

        keep = dialog.button_box.button(QDialogButtonBox.StandardButton.Ok)
        start = next(
            candidate
            for candidate in dialog.button_box.buttons()
            if candidate.text() == "Start Acquisition"
        )
        back = next(
            candidate
            for candidate in dialog.button_box.buttons()
            if candidate.text() == "Back"
        )
        self.assertEqual(keep.property("buttonRole"), "secondary")
        self.assertTrue(keep.isHidden())
        self.assertEqual(start.property("buttonRole"), "primary")
        self.assertEqual(back.property("buttonRole"), "secondary")
        self.assertTrue(start.isEnabled())
        start.click()
        self.assertEqual(dialog.requested_action, "start")
        self.assertEqual(dialog.result(), QDialog.DialogCode.Accepted)
        dialog.deleteLater()
        parent.deleteLater()

    def test_acquisition_confirmation_action_is_primary_and_tracks_action(self) -> None:
        parent = QWidget()
        dialog = AcquisitionPlanDialog(
            parent,
            "Acquisition plan",
            "",
            "Synthetic review details",
            confirmation=True,
            confirmation_action=("Start Acquisition", "start"),
        )

        start = dialog.button_box.button(QDialogButtonBox.StandardButton.Yes)
        back = dialog.button_box.button(QDialogButtonBox.StandardButton.No)
        self.assertEqual(start.text(), "Start Acquisition")
        self.assertEqual(start.property("buttonRole"), "primary")
        self.assertEqual(back.text(), "Back")
        self.assertEqual(back.property("buttonRole"), "secondary")
        start.click()
        self.assertEqual(dialog.requested_action, "start")
        self.assertEqual(dialog.result(), QDialog.DialogCode.Accepted)
        dialog.deleteLater()
        parent.deleteLater()

    def test_prerequisite_dialog_button_roles_preserve_enabled_state(self) -> None:
        parent = QWidget()
        enabled_dialog = PrerequisiteReviewDialog(
            parent,
            "Synthetic prerequisites",
            "",
            can_collect=True,
        )
        disabled_dialog = PrerequisiteReviewDialog(
            parent,
            "Synthetic prerequisites",
            "Blocked by synthetic fixture",
            can_collect=False,
        )

        self.assertEqual(enabled_dialog.collect_button.property("buttonRole"), "primary")
        self.assertEqual(enabled_dialog.cancel_button.property("buttonRole"), "secondary")
        self.assertEqual(enabled_dialog.collect_button.text(), "Start Prerequisite Collection")
        self.assertEqual(enabled_dialog.cancel_button.text(), "Back")
        self.assertTrue(enabled_dialog.collect_button.isEnabled())
        self.assertFalse(disabled_dialog.collect_button.isEnabled())
        self.assertEqual(disabled_dialog.collect_button.property("buttonRole"), "primary")
        enabled_dialog.cancel_button.click()
        self.assertEqual(enabled_dialog.result(), QDialog.DialogCode.Rejected)

        enabled_dialog.deleteLater()
        disabled_dialog.deleteLater()
        parent.deleteLater()

    def test_monitor_activity_drag_preserves_diagnostics_and_graph_geometry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            temporary_path = Path(temporary_directory)
            storage_parent = temporary_path / "synthetic-storage"
            storage_parent.mkdir()
            registry = ArtifactRegistry.load(REGISTRY_PATH)
            database = Database(temporary_path / "metadata.sqlite3")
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
                def graph_sizing(chart):
                    margins = chart.layout().contentsMargins()
                    canvas = chart.plot_canvas
                    strip = chart.parentWidget()
                    return (
                        chart.height(),
                        chart.minimumHeight(),
                        chart.maximumHeight(),
                        chart.sizePolicy().verticalPolicy(),
                        canvas.height(),
                        canvas.minimumHeight(),
                        canvas.maximumHeight(),
                        canvas.sizePolicy().verticalPolicy(),
                        canvas.height() - 32,
                        strip.height(),
                        strip.minimumHeight(),
                        strip.maximumHeight(),
                        (
                            margins.left(),
                            margins.top(),
                            margins.right(),
                            margins.bottom(),
                        ),
                        chart.layout().spacing(),
                        chart.layout().stretch(1),
                    )

                window.resize(1100, 760)
                window.show()
                window.navigate("dashboard")
                self.app.processEvents()
                dashboard_sizes = {
                    key: graph_sizing(chart)
                    for key, chart in window.dashboard_charts.items()
                }
                dashboard_widths = {
                    key: chart.width()
                    for key, chart in window.dashboard_charts.items()
                }
                window.navigate("monitor")
                window._monitor_state(True)
                window.diagnostics_toggle.setChecked(True)
                end = datetime.now(timezone.utc)
                samples = [
                    (end - timedelta(seconds=offset), value)
                    for offset, value in ((60, 35.0), (30, 52.0), (0, 44.0))
                ]
                for chart in window.monitor_charts.values():
                    chart.set_samples(samples)
                self.app.processEvents()

                graph_sizes = {
                    key: graph_sizing(chart)
                    for key, chart in window.monitor_charts.items()
                }
                graph_widths = {
                    key: chart.width()
                    for key, chart in window.monitor_charts.items()
                }
                self.assertEqual(graph_sizes, dashboard_sizes)
                self.assertLessEqual(max(graph_widths.values()) - min(graph_widths.values()), 1)
                self.assertTrue(
                    all(
                        abs(graph_widths[key] - dashboard_widths[key]) <= 8
                        for key in graph_widths
                    )
                )

                window.diagnostics.setPlainText("Synthetic diagnostic output\n" * 20)
                self.app.processEvents()
                lower = window.monitor_table.parentWidget()
                window.monitor_scroll.verticalScrollBar().setValue(
                    window.monitor_scroll.verticalScrollBar().maximum()
                )
                self.app.processEvents()
                before_activity = lower.height()
                before_diagnostics = window.diagnostics.height()
                before_content = window.monitor_scroll.widget().height()
                required_text_height = (
                    window.diagnostics.fontMetrics().lineSpacing() * 12
                    + 2 * window.diagnostics.document().documentMargin()
                    + 2 * window.diagnostics.frameWidth()
                    + 8
                )
                self.assertGreaterEqual(
                    window.diagnostics.minimumHeight(),
                    max(260, required_text_height),
                )
                self.assertGreaterEqual(before_diagnostics, 260)
                window._resize_monitor_activity(before_activity + 100)
                self.app.processEvents()

                self.assertGreaterEqual(lower.height(), before_activity + 95)
                self.assertEqual(window.diagnostics.height(), before_diagnostics)
                self.assertGreaterEqual(
                    window.monitor_scroll.widget().height(),
                    before_content + 95,
                )
                self.assertEqual(window.monitor_table.height(), window.run_timeline.height())
                self.assertEqual(
                    graph_sizes,
                    {
                        key: graph_sizing(chart)
                        for key, chart in window.monitor_charts.items()
                    },
                )
                self.assertGreater(window.monitor_scroll.verticalScrollBar().maximum(), 0)

                expanded_content = window.monitor_scroll.widget().height()
                lower.setSizes([lower.width() * 2 // 3, lower.width() // 3])
                self.app.processEvents()
                self.assertNotEqual(
                    window.monitor_table.width(),
                    window.run_timeline.width(),
                )
                window._resize_monitor_activity(300)
                self.app.processEvents()
                self.assertEqual(lower.height(), 300)
                self.assertEqual(window.diagnostics.height(), before_diagnostics)
                self.assertLess(window.monitor_scroll.widget().height(), expanded_content)

                page_height_with_details = window.monitor_scroll.widget().height()
                window.diagnostics_toggle.setChecked(False)
                self.app.processEvents()
                self.assertFalse(window.diagnostics.isVisible())
                self.assertLess(window.monitor_scroll.widget().height(), page_height_with_details)
                window.diagnostics_toggle.setChecked(True)
                self.app.processEvents()
                self.assertGreaterEqual(window.diagnostics.height(), 260)
            finally:
                window.close()
                window.deleteLater()
                self.app.processEvents()

    def test_monitor_resize_handle_tracks_a_user_drag(self) -> None:
        parent = QWidget()
        layout = QVBoxLayout(parent)
        activity = QWidget()
        activity.setFixedHeight(380)
        handle = MonitorActivityResizeHandle(
            lambda height: activity.setFixedHeight(max(300, height)),
            lambda: activity.height(),
        )
        layout.addWidget(activity)
        layout.addWidget(handle)
        parent.resize(420, 470)
        parent.show()
        self.app.processEvents()

        local_start = QPointF(handle.width() / 2, handle.height() / 2)
        global_start = QPointF(handle.mapToGlobal(local_start.toPoint()))
        QApplication.sendEvent(
            handle,
            QMouseEvent(
                QMouseEvent.Type.MouseButtonPress,
                local_start,
                global_start,
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            ),
        )
        QApplication.sendEvent(
            handle,
            QMouseEvent(
                QMouseEvent.Type.MouseMove,
                local_start + QPointF(0, 80),
                global_start + QPointF(0, 80),
                Qt.MouseButton.NoButton,
                Qt.MouseButton.LeftButton,
                Qt.KeyboardModifier.NoModifier,
            ),
        )
        QApplication.sendEvent(
            handle,
            QMouseEvent(
                QMouseEvent.Type.MouseButtonRelease,
                local_start + QPointF(0, 80),
                global_start + QPointF(0, 80),
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.NoButton,
                Qt.KeyboardModifier.NoModifier,
            ),
        )

        self.assertEqual(activity.height(), 460)
        parent.close()
        parent.deleteLater()


if __name__ == "__main__":
    unittest.main()
