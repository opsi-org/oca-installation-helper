# This file is part of the desktop management solution opsi http://www.opsi.org
# Copyright (c) 2023-2026 uib GmbH <info@uib.de>
# This code is owned by the uib GmbH, Mainz, Germany (uib.de). All rights reserved.
# License: AGPL-3.0-only

"""
oca-installation-helper tests

test for utility functions
"""

import platform
import re

import pytest
from pytest import CaptureFixture

from ocainstallationhelper.utils import (
	build_start_process_script,
	decode_password,
	encode_password,
	get_installed_oca_version,
	get_ip_interfaces,
	get_mac_address,
	get_resource_path,
	quote_powershell_string,
	show_message,
)


def test_encode_decode_password() -> None:
	text = r"asdf1234.,+-!'§$%&/()=?{[]}"
	assert text != encode_password(text)
	assert text == decode_password(encode_password(text))


def test_get_mac_address() -> None:
	address = get_mac_address()
	assert address is not None
	assert re.match("^" + r"[a-fA-F0-9]{2}:" * 5 + "[a-fA-F0-9]{2}$", address)


def test_get_resource_path() -> None:
	assert "oca-installation-helper" in get_resource_path(".")


def test_version_files() -> None:
	get_installed_oca_version()


@pytest.mark.skipif(platform.system().lower() == "windows", reason="We do not want to open gui during test")
def test_show_message(capsys: CaptureFixture) -> None:
	show_message("test out")
	out, err = capsys.readouterr()
	assert out == "test out"
	assert err == ""
	show_message("test err", "stderr")
	out, err = capsys.readouterr()
	assert out == ""
	assert err == "test err"
	with pytest.raises(ValueError):
		show_message("test", "invalid")


def test_get_ip_interfaces() -> None:
	interfaces = list(get_ip_interfaces())
	assert interfaces
	for interface in interfaces:
		assert interface.ip
		assert interface.network


@pytest.mark.parametrize(
	"value, expected",
	[
		("simple", "'simple'"),
		("with space", "'with space'"),
		("it's", "'it''s'"),
		("\u2018curly\u2019", "'\u2018\u2018curly\u2019\u2019'"),
		("$env:USERNAME `n $(calc)", "'$env:USERNAME `n $(calc)'"),
		('with "double"', "'with \"double\"'"),
		("", "''"),
	],
)
def test_quote_powershell_string(value: str, expected: str) -> None:
	assert quote_powershell_string(value) == expected


def test_build_start_process_script() -> None:
	script = build_start_process_script(
		r"C:\Users\O'Brien\opsi-script.exe",
		[r"C:\Program Files\setup.opsiscript", "/clientid", "client.domain.local", "/password", "pa'ss$word"],
	)
	quoted_arguments = [
		"'\"C:\\Program Files\\setup.opsiscript\"'",
		"'\"/clientid\"'",
		"'\"client.domain.local\"'",
		"'\"/password\"'",
		"'\"pa''ss$word\"'",
	]
	assert script == (
		f"Start-Process -Verb runas -FilePath 'C:\\Users\\O''Brien\\opsi-script.exe' -ArgumentList {','.join(quoted_arguments)} -Wait"
	)


def test_encode_password_rejects_unsupported_characters() -> None:
	with pytest.raises(ValueError):
		encode_password("pass\u20acword")
