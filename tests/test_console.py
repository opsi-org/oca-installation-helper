# This file is part of the desktop management solution opsi http://www.opsi.org
# Copyright (c) 2023-2026 uib GmbH <info@uib.de>
# This code is owned by the uib GmbH, Mainz, Germany (uib.de). All rights reserved.
# License: AGPL-3.0-only

import asyncio
import platform
from pathlib import Path
from unittest.mock import patch

import pytest
from rich.text import Text

import ocainstallationhelper.console
from ocainstallationhelper import logger

from .utils import get_installation_helper


@pytest.mark.asyncio
async def test_cancel_button() -> None:
	with (
		get_installation_helper() as installation_helper,
		patch("ocainstallationhelper.console.ConsoleDialog.on_mount"),
		patch("ocainstallationhelper.__main__.sys.exit") as exit_mock,
	):
		app = ocainstallationhelper.console.ConsoleDialog(installation_helper)
		async with app.run_test() as pilot:
			await pilot.click("#cancel")
			assert exit_mock.called


@pytest.mark.asyncio
async def test_install_button() -> None:
	with (
		patch("ocainstallationhelper.console.ConsoleDialog.on_mount"),
		get_installation_helper() as installation_helper,
		patch("tests.utils.InstallationHelper.install"),
		patch("ocainstallationhelper.__main__.INSTALLATION_SUCCESS_CLOSE_DELAY", 0),
	):
		app = ocainstallationhelper.console.ConsoleDialog(installation_helper)
		installation_helper.dialog = app
		closed = asyncio.Event()
		close = app.close
		with patch.object(app, "close", side_effect=lambda: (close(), closed.set())):
			async with app.run_test() as pilot:
				await pilot.click("#install")
				await asyncio.wait_for(closed.wait(), timeout=1)
				logger.devel("Checking for closed app")
				assert app._exit  # install calls close at the end, which exits the app


@pytest.mark.asyncio
async def test_update() -> None:
	with (
		patch("ocainstallationhelper.console.ConsoleDialog.on_mount"),
		get_installation_helper(
			["--client-id", "client.domain.local", "--service-address", "https://server.domain.local:4447"]
		) as installation_helper,
	):
		app = ocainstallationhelper.console.ConsoleDialog(installation_helper)
		installation_helper.dialog = app
		async with app.run_test():
			assert app.inputs["client_id"].value == ""
			assert app.inputs["service_address"].value == ""
			await app.update_values()
			assert app.inputs["client_id"].value == "client.domain.local"
			assert app.inputs["service_address"].value == "https://server.domain.local:4447"


@pytest.mark.asyncio
async def test_show_message_log_path() -> None:
	with (
		patch("ocainstallationhelper.console.ConsoleDialog.on_mount"),
		get_installation_helper() as installation_helper,
	):
		app = ocainstallationhelper.console.ConsoleDialog(installation_helper)
		async with app.run_test():
			assert app.message.renderable == ""

			await app.show_message("foo", severity="error")
			assert isinstance(app.message.renderable, Text)
			assert app.message.renderable._text == ["foo"]
			assert app.message.renderable._spans[0].style == "red"

			await app.show_message("bar", severity="success")
			assert app.message.renderable._text == ["bar"]
			assert app.message.renderable._spans[0].style == "green"

			await app.show_message("baz")
			assert app.message.renderable._text == ["baz"]
			assert not app.message.renderable._spans

			assert app.log_path.renderable == ""
			await app.show_logpath(Path("/tmp/foo.log"))
			assert isinstance(app.log_path.renderable, Text)
			checkstring = "See logs at: /tmp/foo.log"
			if platform.system().lower() == "windows":
				checkstring = checkstring.replace("/", "\\")
			assert app.log_path.renderable._text == [checkstring]


@pytest.mark.asyncio
async def test_on_input_changed() -> None:
	with (
		patch("ocainstallationhelper.console.ConsoleDialog.on_mount"),
		get_installation_helper() as installation_helper,
	):
		app = ocainstallationhelper.console.ConsoleDialog(installation_helper)
		async with app.run_test() as pilot:
			assert installation_helper.config.service_address is None
			await pilot.click("#service_address")
			await pilot.press(*(key for key in "https://server.domain.local:4447"))
			assert installation_helper.config.service_address == "https://server.domain.local:4447"


@pytest.mark.asyncio
async def test_prepare_installation_error_is_shown() -> None:
	with get_installation_helper() as installation_helper:
		app = ocainstallationhelper.console.ConsoleDialog(installation_helper)
		installation_helper.dialog = app
		with patch.object(installation_helper, "prepare_installation", side_effect=ValueError("config broken")):
			async with app.run_test() as pilot:
				await app._prepare_task
				await pilot.pause()
				assert isinstance(app.message.renderable, Text)
				assert app.message.renderable._text == ["config broken"]
				assert app.message.renderable._spans[0].style == "red"
