# This file is part of the desktop management solution opsi http://www.opsi.org
# Copyright (c) 2023-2026 uib GmbH <info@uib.de>
# This code is owned by the uib GmbH, Mainz, Germany (uib.de). All rights reserved.
# License: AGPL-3.0-only

"""
opsi-client-agent installation_helper config class
"""

import argparse
import ipaddress
import itertools
import os
import platform
import re
import socket
from collections.abc import Callable
from configparser import ConfigParser
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from opsi.logging import get_logger
from opsi.opsi.service.model.type import to_host_id
from zeroconf import ServiceBrowser, Zeroconf

from ocainstallationhelper.utils import get_ip_interfaces

if platform.system().lower() == "windows":
	import winreg  # type: ignore[import]

SETUP_SCRIPT_NAME = "setup.opsiscript"
DEFAULT_CONFIG_SERVICE_PORT = 4447
REGISTRY_INSTALL_PARAMS_VALUE = "INSTALL_PARAMS"
REGISTRY_INSTALL_PARAMS_KEYS = (
	"SOFTWARE\\opsi.org\\opsi-client-agent",
	"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\opsi-client-agent",  # legacy location
)

logger = get_logger()


def determine_use_gui(cmdline_args: argparse.Namespace) -> bool:
	use_gui = platform.system().lower() == "windows" or os.environ.get("DISPLAY") not in (None, "")
	if cmdline_args.gui:
		use_gui = True
	if cmdline_args.no_gui:
		use_gui = False
	return use_gui


class Config:
	def __init__(self, cmdline_args: argparse.Namespace, use_gui: bool | None = None) -> None:
		self.client_id: str | None = cmdline_args.client_id
		if self.client_id and self.client_id.endswith("."):
			self.client_id = self.client_id[:-1]
		self.client_key: str | None = None
		self.service_address: str | None = cmdline_args.service_address
		self.service_username: str | None = cmdline_args.service_username
		if self.service_username and self.service_username == self.client_id and self.service_username.endswith("."):
			self.service_username = self.service_username[:-1]
		self.service_password: str | None = cmdline_args.service_password
		self.finalize: str | None = cmdline_args.finalize
		self.dns_domain: str | None = cmdline_args.dns_domain
		self.depot: str | None = cmdline_args.depot
		self.depot_by_network: str | None = cmdline_args.depot_by_network
		self.check_depot_options()
		self.group: str | None = cmdline_args.group
		self._cmdline_sso: bool = bool(cmdline_args.sso)  # explicitly requested, must not be overridden by files / registry
		self.sso: bool = self._cmdline_sso
		self.bootimage: bool = cmdline_args.bootimage or False
		self.setup_after_install: list[str] = []
		if cmdline_args.setup_after_install:
			self.setup_after_install = [val.strip() for val in cmdline_args.setup_after_install.split(",")]
		self.set_product_actions: dict[str, str] = {}
		if cmdline_args.set_product_actions:
			for item in cmdline_args.set_product_actions.split(","):
				if ":" in item:
					product, action = item.split(":", 1)
				else:
					product, action = item, "setup"
				self.set_product_actions[product.strip()] = action.strip()

		self.use_gui: bool = use_gui if use_gui is not None else determine_use_gui(cmdline_args)

		self.set_mac_address: bool = True
		if cmdline_args.no_set_mac_address:
			self.set_mac_address = False

		self._cmdline_non_interactive: bool = bool(cmdline_args.non_interactive)  # must not be overridden by files / registry
		self.interactive: bool = not self._cmdline_non_interactive
		self.force_recreate_client: bool = cmdline_args.force_recreate_client
		self.read_conf_files: tuple[Path | str, ...] = cmdline_args.read_conf_files
		self.install_condition: str | None = cmdline_args.install_condition
		self.end_command: str | None = cmdline_args.end_command
		self.end_marker: str | None = cmdline_args.end_marker
		self.oca_package_source: Path | None = cmdline_args.oca_package_source
		self.opsi_script_package_source: Path | None = cmdline_args.opsi_script_package_source
		self.opsi_script: Path | None = None
		self.log_file: str | None = cmdline_args.log_file

		self.zeroconf: Zeroconf | None = None
		self.zeroconf_addresses: list[str] = []
		self.zeroconf_idx: int = -1

		logger.debug(
			"Config from cmdline: interactive=%s, client_id=%s, service_address=%s, "
			"service_username=%s, service_password=%s, depot=%s, group=%s, "
			"force_recreate_client=%s, finalize=%s, dns_domain=%s, "
			"read_conf_files=%s, install_condition=%s, set_mac_address=%s, "
			"end_command=%s, end_marker=%s, sso=%s",
			self.interactive,
			self.client_id,
			self.service_address,
			self.service_username,
			"*" * len(self.service_password or ""),
			self.depot,
			self.group,
			self.force_recreate_client,
			self.finalize,
			self.dns_domain,
			self.read_conf_files,
			self.install_condition,
			self.set_mac_address,
			self.end_command,
			self.end_marker,
			self.sso,
		)

	def check_depot_options(self) -> None:
		if self.depot and self.depot_by_network:
			logger.error("Both depot and depot_by_network are set.")
			raise ValueError("Both depot and depot_by_network are set.")

	def get_config_file_paths(self, base_dir: Path) -> list[Path]:
		result = []
		for conffile in self.read_conf_files:
			if conffile == "install.conf":
				path = base_dir / "files" / "custom" / "install.conf"
				if not path.exists():
					path = base_dir / "install.conf"
			elif conffile == "config.ini":
				path = base_dir / "files" / "opsi" / "cfg" / "config.ini"
			elif conffile == "opsiclientd.conf":
				path = self.opsiclientd_conf
			else:
				path = Path(conffile)

			try:
				if path.exists():
					result.append(path)
				else:
					logger.info("Config file '%s' not found", path)
			except PermissionError:
				logger.info("No permission to open file '%s'", path)
		return result

	def fill_config_from_files(self, base_dir: Path) -> None:
		config_files = self.get_config_file_paths(base_dir)
		placeholder_regex = re.compile(r"#\@(\w+)\**#+")
		placeholder_regex_new = re.compile(r"%([\w\-]+)%")

		def get_value_from_config_file(key_tuples: list[tuple[str, str]]) -> str | None:
			for section, key in key_tuples:
				result = config.get(section, key, fallback=None)
				if result and not placeholder_regex.search(result) and not placeholder_regex_new.search(result):
					return result
			return None

		for config_file in config_files:
			try:
				logger.info("Reading config file '%s'", config_file)
				config = ConfigParser(interpolation=None)  # values may contain '%' (placeholders, passwords)
				with open(config_file, "r", encoding="utf-8") as file:
					data = file.read().replace("\r\n", "\n")
					if config_file.name == "install.conf" and "[install]" not in data:
						data = "[install]\n" + data
					config.read_string(data)

					self.client_id = self.client_id or get_value_from_config_file(
						[("install", "client_id"), ("global", "host_id")]  # install.conf, config.ini  # opsiclientd.conf
					)
					self.service_address = self.service_address or get_value_from_config_file(
						[("install", "service_address"), ("config_service", "url")]  # install.conf, config.ini  # opsiclientd.conf
					)
					self.service_username = self.service_username or get_value_from_config_file(
						[
							("install", "service_username"),  # install.conf
							("install", "client_id"),  # config.ini
							("global", "host_id"),  # opsiclientd.conf
						]
					)
					self.service_password = self.service_password or get_value_from_config_file(
						[
							("install", "service_password"),  # install.conf
							("install", "client_key"),  # config.ini
							("global", "opsi_host_key"),  # opsiclientd.conf
						]
					)
					self.depot = self.depot or get_value_from_config_file(
						[
							("install", "depot"),  # install.conf
						]
					)
					self.group = self.group or get_value_from_config_file(
						[
							("install", "group"),  # install.conf
						]
					)
					self.dns_domain = self.dns_domain or get_value_from_config_file(
						[
							("install", "dns_domain"),  # install.conf
							("install", "client_domain"),  # config.ini
						]
					)
					sso = config.get("install", "sso", fallback=None)  # install.conf
					if sso and not placeholder_regex.search(sso) and not placeholder_regex_new.search(sso):
						self.sso = self._cmdline_sso or sso.lower().strip() in ("yes", "true", "on", "1")
					val = config.get("install", "interactive", fallback=None)  # install.conf
					if val and not placeholder_regex.search(val) and not placeholder_regex_new.search(val):
						self.interactive = not self._cmdline_non_interactive and val.lower().strip() in ("yes", "true", "on", "1")
					logger.debug(
						"Config after reading '%s': interactive=%s, client_id=%s, service_address=%s, "
						"service_username=%s, service_password=%s, dns_domain=%s",
						config_file,
						self.interactive,
						self.client_id,
						self.service_address,
						self.service_username,
						"*" * len(self.service_password or ""),
						self.dns_domain or "",
					)
			except Exception as err:
				logger.exception(str(err))  # noqa: TRY401

	@property
	def opsiclientd_conf(self) -> Path:
		if platform.system().lower() == "windows":
			programs_paths = [
				Path(programs) / "opsi.org" / "opsi-client-agent" / "opsiclientd" / "opsiclientd.conf"
				for programs in (
					os.environ.get("PROGRAMW6432"),
					os.environ.get("PROGRAMFILES(X86)") or os.environ.get("PROGRAMFILES"),
				)
				if programs
			]
			for path in programs_paths:
				if path.exists():
					return path
			if programs_paths:
				return programs_paths[0]
		if platform.system().lower() in ("linux", "darwin"):
			return Path("/etc/opsi-client-agent/opsiclientd.conf")
		raise ValueError(f"Unrecognised platform {platform.system()}.")

	@property
	def oca_package(self) -> str:
		if platform.system().lower() == "windows":
			return "opsi-client-agent"
		if platform.system().lower() == "linux":
			return "opsi-linux-client-agent"
		if platform.system().lower() == "darwin":
			return "opsi-mac-client-agent"
		raise NotImplementedError(f"Not implemented for {platform.system()}")

	@property
	def opsi_script_path(self) -> Path:
		return self.opsi_script_path_candidates[0]

	@property
	def opsi_script_path_candidates(self) -> tuple[Path, ...]:
		system = platform.system().lower()
		if system == "windows":
			machine = (os.environ.get("PROCESSOR_ARCHITEW6432") or platform.machine()).lower()
			x86 = Path("windows") / "x86" / "opsi-script.exe"
			if machine in ("amd64", "x86_64", "arm64", "aarch64"):
				return (Path("windows") / "x64" / "opsi-script.exe", x86)
			return (x86,)
		if system == "linux":
			return (Path("linux") / "x64" / "opsi-script",)
		if system == "darwin":
			x64 = Path("macos") / "x64" / "opsi-script.app" / "Contents" / "MacOS" / "opsi-script"
			machine = platform.machine().lower()
			if machine in ("arm64", "aarch64"):
				return (Path("macos") / "arm64" / "opsi-script.app" / "Contents" / "MacOS" / "opsi-script", x64)
			return (x64,)
		raise NotImplementedError(f"Not implemented for {platform.system()}")

	def fill_config_from_default(self) -> None:
		# Do not overwrite client_id if explicitely set by parameter or found in config file
		if not self.client_id:
			self.client_id = socket.getfqdn().rstrip(".").lower()
			if self.dns_domain:
				self.client_id = ".".join((self.client_id.split(".")[0], self.dns_domain))

	def fill_config_from_registry(self, parse_args_function: Callable) -> None:
		if platform.system().lower() != "windows":
			return

		def get_registry_value(key: Any, sub_key: str, value_name: str, view: int) -> Any:
			logger.debug("Requesting key %s and value %s (view flag %s)", sub_key, value_name, view)
			with winreg.OpenKey(key, sub_key, 0, winreg.KEY_READ | view) as hkey:  # ty: ignore[missing-attribute]
				(value, _type) = winreg.QueryValueEx(hkey, value_name)  # ty: ignore[missing-attribute]
			return value

		# Prefer the native (64 bit) registry view, fall back to the 32 bit (WOW6432Node) view.
		views = (winreg.KEY_WOW64_64KEY, winreg.KEY_WOW64_32KEY)  # ty: ignore[missing-attribute]
		install_params_string = None
		for sub_key, view in itertools.product(REGISTRY_INSTALL_PARAMS_KEYS, views):
			try:
				install_params_string = get_registry_value(
					winreg.HKEY_LOCAL_MACHINE,  # ty: ignore[missing-attribute]
					sub_key,
					REGISTRY_INSTALL_PARAMS_VALUE,
					view,
				)
			except OSError as error:
				logger.debug("Could not read %s (view flag %s): %s", sub_key, view, error)
				continue
			if install_params_string:
				break
		if not install_params_string:
			logger.info("Could not find install params in registry, skipping fill_config_from_registry.")
			return
		logger.info("Obtained install_params_string %s", install_params_string)
		# Strip quotation marks from parts to allow different formats (like in shell)
		args = parse_args_function([part.strip("\"'") for part in re.split(" |=", install_params_string)])
		self.client_id = self.client_id or args.client_id
		self.service_address = self.service_address or args.service_address
		self.service_username = self.service_username or args.service_username
		self.service_password = self.service_password or args.service_password
		self.depot = self.depot or args.depot
		self.group = self.group or args.group
		self.dns_domain = self.dns_domain or args.dns_domain
		if args.non_interactive:
			self.interactive = False
		if args.sso:
			self.sso = True

	def check_values(self, with_host_key: bool = True) -> None:
		if self.oca_package_source and not self.oca_package_source.exists():
			raise ValueError(f"OCA package source '{self.oca_package_source}' does not exist.")

		if self.oca_package_source and not (self.oca_package_source.is_dir() or self.oca_package_source.is_file()):
			raise ValueError(f"OCA package source '{self.oca_package_source}' is neither a directory nor a file.")

		if self.opsi_script_package_source and not self.opsi_script_package_source.exists():
			raise ValueError(f"opsi-script package '{self.opsi_script_package_source}' does not exist.")

		if self.opsi_script_package_source and not (self.opsi_script_package_source.is_dir() or self.opsi_script_package_source.is_file()):
			raise ValueError(f"opsi-script package '{self.opsi_script_package_source}' is neither a directory nor a file.")

		if not self.service_address:
			raise ValueError("Service address undefined.")

		if not self.client_id:
			raise ValueError("Client id undefined.")

		if with_host_key and not self.client_key:
			raise ValueError("Client key not defined.")

		if not self.finalize:
			raise ValueError("'finalize' parameter undefined.")

		self.service_address = self.service_address.rstrip("/")
		if "://" not in self.service_address:
			self.service_address = f"https://{self.service_address}"
		url = urlparse(self.service_address)
		port = url.port or DEFAULT_CONFIG_SERVICE_PORT
		hostname = str(url.hostname)
		if ":" in hostname:
			hostname = f"[{hostname}]"
		self.service_address = f"{url.scheme}://{hostname}:{port}{url.path}"

		self.client_id = to_host_id(self.client_id)

	def fill_config_from_zeroconf(self) -> None:
		if self.zeroconf:
			self.zeroconf.close()
		try:
			self.zeroconf = Zeroconf()
			ServiceBrowser(zc=self.zeroconf, type_="_opsics._tcp.local.", handlers=[self.zeroconf_handler])
		except Exception as err:
			logger.exception("Failed to start zeroconf: %s", err)  # noqa: TRY401

	def zeroconf_handler(self, zeroconf: Zeroconf, service_type: str, name: str, state_change: Any) -> None:
		info = zeroconf.get_service_info(service_type, name)
		if not info:
			return
		logger.info(
			"opsi config service detected: server=%s, port=%s, version=%s",
			info.server,
			info.port,
			(info.properties.get(b"version") or b"").decode(),
		)
		logger.debug(info)

		if self.service_address:
			return

		ifaces = list(get_ip_interfaces())
		logger.info("Local ip interfaces: %s", [iface.compressed for iface in ifaces])
		for service_address_str in info.parsed_addresses():
			logger.info("Service address: %s", service_address_str)
			try:
				service_address = ipaddress.ip_address(service_address_str)
			except ValueError as err:
				logger.warning("Failed to parse service address '%s': %s", service_address_str, err)
				continue
			for iface in ifaces:
				if service_address in iface.network:
					logger.info("Service address '%s' in network '%s'", service_address, iface.network)
					host = f"[{service_address}]" if service_address.version == 6 else str(service_address)
					service_url = f"https://{host}:{info.port}"
					if service_url not in self.zeroconf_addresses:
						self.zeroconf_addresses.append(service_url)
				else:
					logger.debug("Service address '%s' not in network '%s'", service_address, iface.network)

		if not self.zeroconf_addresses:
			logger.info("No service address matches a local network, not setting service_address from zeroconf")
			return

		self.zeroconf_idx += 1
		if self.zeroconf_idx >= len(self.zeroconf_addresses):
			self.zeroconf_idx = 0

		self.service_address = self.zeroconf_addresses[self.zeroconf_idx]
		logger.debug("Setting new service_address %r from zeroconf", self.service_address)
