# This file is part of the desktop management solution opsi http://www.opsi.org
# Copyright (c) 2023-2026 uib GmbH <info@uib.de>
# This code is owned by the uib GmbH, Mainz, Germany (uib.de). All rights reserved.
# License: AGPL-3.0-only

"""
opsi-client-agent installation_helper backend class
"""

import ipaddress
import platform
import time
from functools import lru_cache
from pathlib import Path

from opsi.exception import BackendAuthenticationError
from opsi.opsi.service.client import ServiceClient, ServiceVerificationFlags, get_service_client
from opsi.opsi.service.model.object import OpsiClient, ProductOnClient

from ocainstallationhelper import logger
from ocainstallationhelper.utils import get_ip_interfaces, get_mac_address


class InstallationUnsuccessful(Exception):
	pass


class Backend:
	def __init__(self, address: str, username: str | None, password: str | None, sso: bool = False) -> None:
		logger.debug("Creating service connection to %s (sso=%s)", address, sso)
		self.service: ServiceClient = get_service_client(
			address=address,
			username=username,
			password=password,
			verify=ServiceVerificationFlags.ACCEPT_ALL,
			sso=sso,
			auto_connect=False,
			connect_timeout=60,  # in case of slow network
			session_lifetime=3600,  # 1 hour session lifetime because of long installation times
		)

		self.service_address: str | None = self.service.base_url
		if platform.system().lower() == "windows":
			self.product_id = "opsi-client-agent"
		elif platform.system().lower() == "linux":
			self.product_id = "opsi-linux-client-agent"
		elif platform.system().lower() == "darwin":
			self.product_id = "opsi-mac-client-agent"
		else:
			raise ValueError(f"Platform {platform.system().lower()} unknown. Aborting.")

	def connect(self, attempts: int = 3) -> None:
		for attempt in range(1, attempts + 1):
			try:
				logger.info("Connecting to OPSI service at %s (attempt %d/%d)", self.service_address, attempt, attempts)
				self.service.connect()
				logger.info("Connected to OPSI service at %s", self.service_address)
				return
			except BackendAuthenticationError:
				logger.error("Authentication at OPSI service %s failed", self.service_address)
				raise  # retrying with the same credentials is pointless
			except Exception as err:  # noqa: BLE001
				logger.warning("Connection attempt %d/%d failed: %s", attempt, attempts, err)
				if attempt < attempts:
					time.sleep(10)
		raise ConnectionError(f"Failed to connect to OPSI service at {self.service_address} after {attempts} attempts")

	def get_domain(self) -> str:
		return self.service.jsonrpc("getDomain")

	def put_client_into_group(self, client_id: str, group: str) -> None:
		try:
			found_group = self.service.jsonrpc("group_getObjects", [[], {"id": group, "type": "HostGroup"}])
			if not found_group:
				logger.warning("HostGroup %s not found. Creating...", group)
				self.service.jsonrpc("group_createHostGroup", [group])
			self.service.jsonrpc(
				"objectToGroup_createObjects",
				[
					{
						"type": "ObjectToGroup",
						"groupType": "HostGroup",
						"groupId": group,
						"objectId": client_id,
					}
				],
			)
			logger.notice("Added %s to group %s", client_id, group)
		except Exception as err:  # noqa: BLE001
			logger.warning("Adding %s to group %s failed: %s", client_id, group, err)

	def assign_client_to_depot(self, client_id: str, depot: str) -> None:
		try:
			self.service.jsonrpc(
				"configState_createObjects",
				[
					{
						"configId": "clientconfig.depot.id",
						"values": [depot],
						"objectId": client_id,
						"type": "ConfigState",
					}
				],
			)
			logger.notice("Assigned %s to depot %s", client_id, depot)
		except Exception as err:  # noqa: BLE001
			logger.warning("Assigning %s to depot %s failed: %s", client_id, depot, err)

	def set_poc_to_installing(self, product_id: str, client_id: str) -> None:
		self.service.jsonrpc(
			"productOnClient_createObjects",
			[
				[
					{
						"type": "ProductOnClient",
						"productType": "LocalbootProduct",
						"clientId": client_id,
						"productId": product_id,
						"installationStatus": "not_installed",
						"actionRequest": "setup",
						"actionProgress": "installing",
					}
				]
			],
		)

	def get_pocs(self, product_id: str, client_id: str) -> list[ProductOnClient]:
		return self.service.jsonrpc("productOnClient_getObjects", [[], {"clientId": client_id, "productId": product_id}])

	def set_product_property(self, client_id: str, property_id: str, value: list[str] | str | bool) -> None:
		self.service.jsonrpc(
			"productPropertyState_createObjects",
			[
				[
					{
						"type": "ProductPropertyState",
						"productId": self.product_id,
						"propertyId": property_id,
						"objectId": client_id,
						"values": value if isinstance(value, list) else [value],
					}
				]
			],
		)

	def set_product_action_requests(self, client_id: str, product_actions: dict[str, str]) -> None:
		self.service.productOnClient_updateObjects(  # ty: ignore[unresolved-attribute]
			[
				ProductOnClient(
					productId=product_id,
					productType="LocalbootProduct",
					clientId=client_id,
					installationStatus="not_installed",
					actionRequest=action_request,
				)
				for product_id, action_request in product_actions.items()
			]
		)

	def evaluate_success(self, client_id: str) -> None:
		product_on_client = self.get_pocs(self.product_id, client_id)
		if not product_on_client or not product_on_client[0]:
			raise InstallationUnsuccessful(f"Product {self.product_id} not found on client {client_id}")
		if not product_on_client[0].installationStatus == "installed":
			raise InstallationUnsuccessful(f"Installation of {self.product_id} on client {client_id} unsuccessful")

	def get_or_create_client(self, client_id: str, force_create: bool = False, set_mac_address: bool = True) -> OpsiClient:
		clients = self.service.jsonrpc("host_getObjects", [[], {"id": client_id}])
		logger.debug("Got client objects: %r", clients)
		mac_address = get_mac_address() if set_mac_address else None
		if not clients or force_create:
			# id, opsiHostKey, description, notes, hardwareAddress, ipAddress,
			# inventoryNumber, oneTimePassword, created, lastSeen
			client_args = [client_id, None, None, None, mac_address]
			logger.info("Creating client: %s", client_args)
			self.service.jsonrpc("host_createOpsiClient", client_args)
			clients = self.service.jsonrpc("host_getObjects", [[], {"id": client_id}])
			logger.debug("Got client objects: %r", clients)
			if not clients:
				raise RuntimeError(f"Failed to create client {client_id}")
			logger.info("Client created")

		# If no hardwareAddress is set on client object, add it
		if set_mac_address and not clients[0].hardwareAddress and mac_address:
			logger.info("Setting mac address to fill previously empty entry.")
			clients[0].hardwareAddress = mac_address
			self.service.jsonrpc("host_updateObjects", clients)

		return clients[0]

	def get_from_depot(self, product: str, destination: Path) -> None:
		logger.notice("Downloading product '%s' to '%s' from depot", product, destination)
		self.service.download(f"/depot/{product}", destination)

	@lru_cache  # noqa: B019
	def get_configserver_id(self) -> str:
		return self.service.jsonrpc("host_getIdents", ["str", {"type": "OpsiConfigserver"}])[0]

	def get_depot_id(self, client_id: str) -> str:
		"""
		Get the depot ID for a given client.
		"""
		try:
			depot_id = self.service.jsonrpc("configState_getClientToDepotserver", [[], [client_id]])[0]["depotId"]
			logger.debug("Depot ID for client %s: %s", client_id, depot_id)
			return depot_id
		except Exception as e:
			logger.error("Failed to get depot ID for client %s: %s", client_id, e)
			raise InstallationUnsuccessful(f"Failed to get depot ID for client {client_id}: {e}") from e

	def get_depot_id_by_network(self) -> str:
		"""
		Get the depot ID for a given client based on its network.
		"""
		depots = self.service.jsonrpc("host_getObjects", [[], {"type": "OpsiDepotserver"}])
		depot_addresses = {depot.id: depot.networkAddress for depot in depots if depot.networkAddress}
		logger.debug("Depot addresses: %s", depot_addresses)

		ifaces = list(get_ip_interfaces())
		logger.info("Local ip interfaces: %s", [iface.compressed for iface in ifaces])
		matches: list[tuple[str, ipaddress.IPv4Network | ipaddress.IPv6Network]] = []
		for depot_id, service_address_str in depot_addresses.items():
			logger.debug("Service address for depot %s: %s", depot_id, service_address_str)
			try:
				service_network = ipaddress.ip_network(service_address_str, strict=False)
			except ValueError as err:
				logger.warning("Failed to parse service address '%s': %s", service_address_str, err)
				continue
			for iface in ifaces:
				if iface.ip in service_network:
					logger.info("Ip '%s' in network '%s'", iface.ip, service_network)
					matches.append((depot_id, service_network))
				else:
					logger.debug("Ip '%s' not in network '%s'", iface.ip, service_network)
		# If multiple matches, prefer the smallest network
		if matches:
			matches.sort(key=lambda x: x[1].prefixlen, reverse=True)
			logger.notice("Selecting depot %s for client based on network %s", matches[0][0], matches[0][1])
			depot_id = matches[0][0]
		else:
			logger.warning("Failed to find depot ID based on network. No depot matches the client's network. Fallback to Configserver.")
			depot_id = self.get_configserver_id()
		return depot_id

	def get_available_oca_version(self, configserver_id: str, depot_id: str) -> tuple[str, str]:
		"""
		Get the available OCA version from the service.
		"""
		dep_ids = list(dict.fromkeys((depot_id, configserver_id)))  # depot first, then configserver; without duplicates
		for dep_id in dep_ids:
			logger.debug("Checking version of %r on depot %s", self.product_id, dep_id)
			pods = self.service.jsonrpc("productOnDepot_getObjects", [[], {"productId": self.product_id, "depotId": dep_id}])
			if pods:
				logger.info("Available OCA version of depot %r: %r", dep_id, pods[0].productVersion)
				return (dep_id, pods[0].productVersion)
			if dep_id != configserver_id:
				logger.warning(
					f"Package {self.product_id!r} not available on depot {dep_id!r}, trying configserver depot {configserver_id!r} instead."
				)

		raise InstallationUnsuccessful(f"Package {self.product_id!r} not available on {dep_ids!r}")

	def stop(self) -> None:
		try:
			self.service.stop()
			logger.info("Disconnected from OPSI service at %s", self.service_address)
		except Exception as err:  # noqa: BLE001
			logger.warning("Failed to disconnect from OPSI service at %s: %s", self.service_address, err)
