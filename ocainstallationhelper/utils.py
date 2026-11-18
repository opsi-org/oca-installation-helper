# This file is part of the desktop management solution opsi http://www.opsi.org
# Copyright (c) 2023-2026 uib GmbH <info@uib.de>
# This code is owned by the uib GmbH, Mainz, Germany (uib.de). All rights reserved.
# License: AGPL-3.0-only

"""
opsi-client-agent installation_helper
"""

from __future__ import annotations

import base64
import ipaddress
import os
import platform
import re
import socket
import sys
from collections.abc import Generator
from pathlib import Path

import psutil
from opsi.system.network import get_network_info

from . import KEY, POSIX_OCA_VERSION_FILE, VERSION_PATTERN, WINDOWS_OCA_VERSION_FILE, logger


def encode_password(cleartext: str) -> str:
	cipher = ""
	for num, char in enumerate(cleartext):
		if ord(char) > 255:
			raise ValueError(f"Character {char!r} at position {num} cannot be encoded (only characters up to U+00FF are supported).")
		key_c = KEY[num % len(KEY)]
		cipher += chr((ord(char) + ord(key_c)) % 256)
	return base64.urlsafe_b64encode(cipher.encode("utf-8")).decode("ascii")


def decode_password(cipher: str) -> str:
	cipher = cipher.replace("{crypt}", "")
	cleartext = ""
	cipher = base64.urlsafe_b64decode(cipher).decode("utf-8")
	for num, char in enumerate(cipher):
		key_c = KEY[num % len(KEY)]
		cleartext += chr((ord(char) - ord(key_c) + 256) % 256)
	return cleartext


def get_resource_path(relative_path: str) -> str:
	"""Get absolute path to resource, works for dev and for PyInstaller"""
	try:
		# PyInstaller creates a temp folder and stores path in _MEIPASS
		base_path = sys._MEIPASS  # ty: ignore[unresolved-attribute]
	except AttributeError:
		base_path = Path(".").absolute()

	return os.path.join(base_path, relative_path)


def get_mac_address() -> str | None:
	network_info = get_network_info()
	logger.debug("Network info: %s", network_info)
	for interface in network_info.interfaces:
		if interface.is_default_gateway and interface.mac_address:
			logger.info("Using mac address of default gateway interface %s: %s", interface.name, interface.mac_address)
			return interface.mac_address

	for interface in network_info.interfaces:
		if interface.mac_address:
			logger.info("Using mac address of interface %s: %s", interface.name, interface.mac_address)
			return interface.mac_address
	logger.warning("No MAC address found on any interface")
	return None


def get_ip_interfaces() -> Generator[ipaddress.IPv4Interface | ipaddress.IPv6Interface]:
	for snics in psutil.net_if_addrs().values():
		for snic in snics:
			if snic.family not in (socket.AF_INET, socket.AF_INET6) or not snic.address or not snic.netmask:
				continue
			try:
				netmask = snic.netmask
				if ":" in netmask:
					yield ipaddress.ip_interface(f"{snic.address.split('%')[0]}/{netmask.lower().count('f') * 4}")
				else:
					yield ipaddress.ip_interface(f"{snic.address.split('%')[0]}/{netmask}")
			except ValueError:
				continue


def get_versionfile_content(version_file: Path) -> str | None:
	if not version_file.exists():
		return None
	content = version_file.read_text(encoding="utf-8")
	match = re.search(VERSION_PATTERN, content)
	if match:
		return match.group(0)
	return None


def get_installed_oca_version() -> str | None:
	if platform.system().lower() == "windows":
		version_file = WINDOWS_OCA_VERSION_FILE
	elif platform.system().lower() in ("linux", "darwin"):
		version_file = POSIX_OCA_VERSION_FILE
	else:
		raise ValueError(f"Invalid system {platform.system()}")
	return get_versionfile_content(version_file)


def show_message(message: str, message_type: str = "stdout") -> None:
	if platform.system().lower() == "windows":
		from .gui import show_message as show_message_gui

		show_message_gui(message, severity="normal")
		return

	if message_type == "stdout":
		sys.stdout.write(message)
	elif message_type == "stderr":
		sys.stderr.write(message)
	else:
		raise ValueError(f"Invalid type {message_type} for show_message")


def make_executable(path: Path) -> None:
	path.chmod(path.stat().st_mode | 0o111)


# PowerShell treats these characters as single quotes
POWERSHELL_SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"


def quote_powershell_string(value: str) -> str:
	"""
	Return value as a single-quoted PowerShell string literal.
	In a single-quoted string nothing is expanded (no variables, no backticks),
	only the single quote characters have to be doubled.
	"""
	escaped = "".join(char * 2 if char in POWERSHELL_SINGLE_QUOTES else char for char in value)
	return f"'{escaped}'"


def build_start_process_script(program: Path | str, arguments: list[str]) -> str:
	"""
	Build the PowerShell script to start a program elevated and wait for it.
	Every argument is enclosed by double quotes to be robust against spaces in params.
	"""
	argument_list = ",".join(quote_powershell_string(f'"{arg}"') for arg in arguments)
	return f"Start-Process -Verb runas -FilePath {quote_powershell_string(str(program))} -ArgumentList {argument_list} -Wait"
