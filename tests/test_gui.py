# This file is part of the desktop management solution opsi http://www.opsi.org
# Copyright (c) 2023-2026 uib GmbH <info@uib.de>
# This code is owned by the uib GmbH, Mainz, Germany (uib.de). All rights reserved.
# License: AGPL-3.0-only

from unittest.mock import MagicMock, patch

from ocainstallationhelper.gui import GUIDialog, Tk, show_message


def test_gui_creates_event_loop_when_no_current_loop_exists() -> None:
	event_loop = MagicMock()
	with (
		patch.object(Tk, "__init__", return_value=None),
		patch.object(GUIDialog, "wm_iconphoto"),
		patch.object(GUIDialog, "title"),
		patch.object(GUIDialog, "_make_button", return_value=MagicMock()),
		patch.object(GUIDialog, "_set_geometry"),
		patch.object(GUIDialog, "_build"),
		patch("ocainstallationhelper.gui.system", return_value="Windows"),
		patch("ocainstallationhelper.gui.Image.open"),
		patch("ocainstallationhelper.gui.ImageTk.PhotoImage"),
		patch("ocainstallationhelper.gui.Frame", return_value=MagicMock()),
		patch("ocainstallationhelper.gui.StringVar", return_value=MagicMock()),
		patch("ocainstallationhelper.gui.Entry", return_value=MagicMock()),
		patch("ocainstallationhelper.gui.Message", return_value=MagicMock()),
		patch("ocainstallationhelper.gui.asyncio.get_event_loop", side_effect=RuntimeError("There is no current event loop")) as get_loop,
		patch("ocainstallationhelper.gui.asyncio.new_event_loop", return_value=event_loop) as new_loop,
	):
		dialog = GUIDialog(MagicMock())

	assert dialog._loop is event_loop
	new_loop.assert_called_once_with()
	get_loop.assert_not_called()


def test_show_message_uses_resizable_text_area() -> None:
	window = MagicMock()
	text = MagicMock()
	with (
		patch("ocainstallationhelper.gui.Tk", return_value=window),
		patch("ocainstallationhelper.gui.Text", return_value=text),
	):
		show_message("help text")

	text.pack.assert_called_once_with(fill="both", expand=True, padx=20, pady=20)
	window.geometry.assert_called_once_with("800x600")
	window.minsize.assert_called_once_with(400, 200)


def test_open_logs_uses_run_command() -> None:
	dialog = MagicMock()
	dialog.relevant_log_file = "/tmp/test.log"
	with patch("ocainstallationhelper.gui.system", return_value="Windows"), patch("ocainstallationhelper.gui.run_command") as run_command:
		GUIDialog.open_logs(dialog)
	run_command.assert_called_once_with(["notepad.exe", "/tmp/test.log"], wait=False, detach=True, discard_output="both")


def test_open_logs_without_log_file_does_nothing() -> None:
	dialog = MagicMock()
	dialog.relevant_log_file = ""
	with patch("ocainstallationhelper.gui.run_command") as run_command:
		GUIDialog.open_logs(dialog)
	run_command.assert_not_called()


def test_open_logs_logs_error_on_failure() -> None:
	dialog = MagicMock()
	dialog.relevant_log_file = "/tmp/test.log"
	with (
		patch("ocainstallationhelper.gui.system", return_value="Linux"),
		patch("ocainstallationhelper.gui.run_command", side_effect=FileNotFoundError("xdg-open")),
		patch("ocainstallationhelper.gui.logger") as logger,
	):
		GUIDialog.open_logs(dialog)
	logger.error.assert_called_once()
