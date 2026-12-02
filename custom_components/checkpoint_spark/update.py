"""Firmware update entity: installed image vs. latest GA firmware from Check Point's release article."""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

import aiohttp

from homeassistant.components.update import UpdateEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.entity_platform import AddConfigEntryEntitiesCallback

from . import release
from .coordinator import SparkConfigEntry, SparkCoordinator
from .sensor import SparkEntity

_LOGGER = logging.getLogger(__name__)

PARALLEL_UPDATES = 1
SCAN_INTERVAL = timedelta(hours=12)


def _label(version: str, build: str) -> str:
    return f"{version} ({build})"


class SparkFirmwareUpdate(SparkEntity, UpdateEntity):
    """Shows whether Check Point lists a newer GA build for the installed firmware line.

    Information only: installing stays with the gateway (auto-upgrade or its web UI)."""

    _attr_translation_key = "firmware"
    _attr_entity_category = EntityCategory.DIAGNOSTIC
    _attr_should_poll = True   # coordinator gives the installed image, polling fetches the article

    def __init__(self, coordinator: SparkCoordinator, sk: str) -> None:
        super().__init__(coordinator, "firmware_update")
        self._sk = sk
        self._attr_release_url = release.SK_URL.format(sk=sk)
        self._latest: dict[str, Any] | None = None

    def _installed(self) -> dict[str, str] | None:
        return release.parse_image(self.coordinator.data.system.get("firmware"))

    @property
    def installed_version(self) -> str | None:
        inst = self._installed()
        return _label(inst["version"], inst["build"]) if inst else None

    @property
    def latest_version(self) -> str | None:
        inst = self._installed()
        if not inst or not self._latest:
            return None
        ga = self._latest["ga"]
        # a newer build than the article lists (hotfix, staged release) is not an update
        if int(ga["build"]) <= int(inst["build"]):
            return self.installed_version
        return _label(ga["version"], ga["build"])

    def version_is_newer(self, latest_version: str, installed_version: str) -> bool:
        return latest_version != installed_version

    @property
    def release_summary(self) -> str | None:
        if not self._latest:
            return None
        rec = self._latest.get("recommended")
        parts = [f"Check Point {self._sk}"]
        if rec:
            parts.append(f"Recommended: {_label(rec['version'], rec['build'])}")
        if self._latest.get("last_modified"):
            parts.append(f"Updated: {self._latest['last_modified']}")
        return " · ".join(parts)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_schedule_update_ha_state(True)   # first check right away, without delaying setup

    async def async_update(self) -> None:
        """Fetch the release article (every SCAN_INTERVAL; the gateway itself is not touched)."""
        session = async_get_clientsession(self.hass)
        try:
            async with session.get(self._attr_release_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                resp.raise_for_status()
                page = await resp.text()
        except (TimeoutError, aiohttp.ClientError) as err:
            _LOGGER.debug("Release article %s not reachable: %s", self._sk, err)
            return
        parsed = release.parse_release_page(page)
        if not parsed:
            _LOGGER.warning("Release article %s: no GA firmware row found (page layout changed?)", self._sk)
            return
        self._latest = parsed


async def async_setup_entry(
    hass: HomeAssistant,
    entry: SparkConfigEntry,
    async_add_entities: AddConfigEntryEntitiesCallback,
) -> None:
    coordinator = entry.runtime_data
    inst = release.parse_image(coordinator.data.system.get("firmware"))
    sk = release.sk_for_line(inst["line"]) if inst else None
    if sk:
        async_add_entities([SparkFirmwareUpdate(coordinator, sk)])
    elif inst:
        _LOGGER.info("No release article known for firmware line %s, no update entity", inst["line"])
