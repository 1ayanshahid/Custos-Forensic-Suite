import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QWidget

from GUI.services.core import ArtifactRegistry
from GUI.ui.components import NotificationToast, StatusPill
from GUI.ui.inspection import _structured
from GUI.ui.main_window import MainWindow
from GUI.ui.prerequisite_dialog import PrerequisiteReviewDialog


PROJECT_ROOT = Path(__file__).resolve().parents[2]
REGISTRY_PATH = PROJECT_ROOT / "GUI" / "integrations" / "registry" / "artifacts.yaml"


class GuiMinorCorrectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.application = QApplication.instance() or QApplication([])

    def test_status_pill_size_hint_contains_full_short_keywords(self) -> None:
        for text in (
            "Partial results",
            "Running",
            "Cancelled",
            "Unchecked",
            "Checked",
            "Successful",
            "Pending",
        ):
            with self.subTest(text=text):
                pill = StatusPill(text, "info")
                metrics = pill.fontMetrics()
                self.assertGreaterEqual(
                    pill.sizeHint().width(),
                    metrics.horizontalAdvance(text) + 28,
                )
                pill.deleteLater()

    def test_prerequisite_dialog_has_visible_heading_and_structured_sections(self) -> None:
        parent = QWidget()
        details = "\n".join((
            "PREREQUISITE SUMMARY",
            "Case: 110 / Ayan Shahid",
            "Profile: Standard",
            "Required prerequisite jobs: 2",
            "Dependent artifacts: 3",
            "",
            "SELECTED DEPENDENTS",
            "• A10 — USB History",
            "",
            "REQUIRED PREREQUISITES",
            "A08 — Registry Hives",
            "Required by: A10",
            "Output location: E:\\Synthetic\\A08",
        ))
        dialog = PrerequisiteReviewDialog(
            parent,
            details,
            "The prerequisite jobs can run in the background.",
            can_collect=True,
        )
        self.assertEqual(dialog.findChild(QWidget, "dialogTitle") if False else dialog.windowTitle(), "Collect Prerequisite Artifacts")
        self.assertIn("Review prerequisites", [dialog.layout().itemAt(0).widget().text(), *[]])
        self.assertIn("PREREQUISITE SUMMARY", dialog.details_text.toPlainText())
        self.assertIn("Output location:", dialog.details_text.toPlainText())
        dialog.deleteLater()
        parent.deleteLater()

    def test_inspect_json_field_column_is_wide_and_resizable(self) -> None:
        tree = _structured(
            '{"schema_version":"2.0","document_type":"artifact_data","acquisition_run_id":"abc"}',
            ".json",
        )
        self.assertIsNotNone(tree)
        self.assertGreaterEqual(tree.columnWidth(0), 220)
        tree.deleteLater()

    def test_notification_toast_has_separate_title_and_message(self) -> None:
        parent = QWidget()
        toast = NotificationToast(parent)
        toast.show_message(
            "The acquisition was cancelled.",
            "info",
            "#ed694b",
            title="Acquisition cancelled",
        )
        self.assertEqual(toast.title_label.text(), "Acquisition cancelled")
        self.assertIn("cancelled", toast.message_label.text())
        toast.hide()
        toast.deleteLater()
        parent.deleteLater()

    def test_all_registered_artifacts_have_specific_non_contract_detail_tabs(self) -> None:
        registry = ArtifactRegistry.load(REGISTRY_PATH)
        for artifact in registry.artifacts:
            with self.subTest(artifact_id=artifact.artifact_id):
                technical = MainWindow._catalogue_technical_details(None, artifact)
                output = MainWindow._catalogue_output_details(None, artifact)
                self.assertNotIn("Registered output contract", technical)
                self.assertNotIn("Destination interface:", output)
                self.assertNotIn("Registered contract:", output)
                self.assertIn(artifact.details.get("what") or "", output)
                self.assertIn(artifact.details.get("source") or "Source", technical)


if __name__ == "__main__":
    unittest.main()
