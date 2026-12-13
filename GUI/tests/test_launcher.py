from __future__ import annotations

import os
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from GUI.launcher import main as launch_gui
from GUI.main import _startup_arguments
from GUI.services.elevated_collector import decode_request, encode_request


PROJECT_ROOT = Path(__file__).resolve().parents[2]


class GuiLauncherTests(unittest.TestCase):
    @unittest.skipUnless(os.name == "nt", "Windows UAC launcher behavior")
    def test_elevated_launch_preserves_unicode_arguments_and_source_profile(self) -> None:
        source_profile = r"C:\Users\Examiner Ω"
        local_app_data = source_profile + r"\AppData\Local"
        launch_arguments = ["--fixture-path", r"E:\Evidence Ω\case folder"]
        with (
            patch.dict(
                os.environ,
                {
                    "USERPROFILE": source_profile,
                    "LOCALAPPDATA": local_app_data,
                    "USERNAME": "Examiner Ω",
                },
            ),
            patch("GUI.launcher._gui_instance_is_locked", return_value=False),
            patch("GUI.launcher.is_windows_administrator", return_value=False),
            patch("GUI.launcher.start_elevated_process", return_value=123) as start_elevated,
            patch("GUI.launcher._close_process_handle") as close_handle,
        ):
            result = launch_gui(launch_arguments)

        self.assertEqual(result, 0)
        executable, arguments, working_directory = start_elevated.call_args.args
        self.assertEqual(executable, sys.executable)
        self.assertEqual(working_directory, PROJECT_ROOT)
        self.assertEqual(arguments[:3], ["-m", "GUI.main", "--custos-launch-context"])
        context = decode_request(arguments[3])
        self.assertEqual(context["USERPROFILE"], source_profile)
        self.assertEqual(context["LOCALAPPDATA"], local_app_data)
        self.assertEqual(arguments[4:], launch_arguments)
        close_handle.assert_called_once_with(123)

    @unittest.skipUnless(os.name == "nt", "Windows UAC launcher behavior")
    def test_already_elevated_launch_does_not_request_a_second_process(self) -> None:
        with (
            patch("GUI.launcher._gui_instance_is_locked", return_value=False),
            patch("GUI.launcher.is_windows_administrator", return_value=True),
            patch("GUI.main.main", return_value=0) as run_gui,
            patch("GUI.launcher.start_elevated_process") as start_elevated,
        ):
            result = launch_gui(["--option", "Unicode Ω path"])

        self.assertEqual(result, 0)
        self.assertEqual(run_gui.call_count, 1)
        self.assertEqual(run_gui.call_args.args[0][-2:], ["--option", "Unicode Ω path"])
        start_elevated.assert_not_called()

    @unittest.skipUnless(os.name == "nt", "Windows UAC launcher behavior")
    def test_uac_cancellation_reports_no_gui_or_collection_started(self) -> None:
        with (
            patch("GUI.launcher._gui_instance_is_locked", return_value=False),
            patch("GUI.launcher.is_windows_administrator", return_value=False),
            patch(
                "GUI.launcher.start_elevated_process",
                side_effect=OSError(1223, "The operation was canceled"),
            ),
            patch("GUI.launcher._show_launch_error") as show_error,
            patch("GUI.launcher._close_process_handle") as close_handle,
        ):
            result = launch_gui([])

        self.assertEqual(result, 1)
        self.assertIn("cancelled", show_error.call_args.args[0].casefold())
        self.assertIn("no collector", show_error.call_args.args[0].casefold())
        close_handle.assert_not_called()

    def test_main_restores_launcher_source_profile_context(self) -> None:
        context = {
            "LOCALAPPDATA": r"C:\Users\Examiner Ω\AppData\Local",
            "USERPROFILE": r"C:\Users\Examiner Ω",
        }
        token = encode_request(context)
        with patch.dict(os.environ, {}, clear=False):
            arguments = _startup_arguments(
                ["--custos-launch-context", token, "--fixture-path", "Evidence Ω"]
            )
            self.assertEqual(arguments, ["--fixture-path", "Evidence Ω"])
            self.assertEqual(os.environ["LOCALAPPDATA"], context["LOCALAPPDATA"])
            self.assertEqual(os.environ["USERPROFILE"], context["USERPROFILE"])
            self.assertEqual(os.environ["CUSTOS_SOURCE_PROFILE"], context["USERPROFILE"])


if __name__ == "__main__":
    unittest.main()
