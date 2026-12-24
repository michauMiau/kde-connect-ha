"""Device tracker platform for KDE Connect peers (delegates to entities.py)."""

from __future__ import annotations

import logging
from collections.abc import Callable

from homeassistant.components.device_tracker import ScannerEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

from .const import DOMAIN
from .entities import KdePresenceEntity, device_tracker_entities_for_peer

_LOGGER = logging.getLogger(__name__)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: Callable[[list[ScannerEntity]], None],
) -> bool:
    """Add presence entities for one peer config entry."""
    runtime = hass.data.get(DOMAIN, {}).get(entry.entry_id)
    if runtime is None:
        return False

    entities: list[ScannerEntity] = []
    for device_id, peer in runtime["peers"].items():
        entities.extend(device_tracker_entities_for_peer(peer, runtime["states"][device_id]))

    async_add_entities(entities)
    # Presence was disabled by default before the enabled-default fix; an
    # existing registry entry keeps that flag (async_get_or_create does not
    # re-evaluate it), so re-enable only integration-disabled entries.
    registry = hass.entity_registry
    for entity in entities:
        if not isinstance(entity, KdePresenceEntity):
            continue
        try:
            entry_id = registry.async_get_entity_id("device_tracker", DOMAIN, entity.unique_id)
            if entry_id is None:
                continue
            entry = registry.async_get(entry_id)
            if entry is not None and str(entry.disabled_by) == "integration":
                registry.async_update_entity(entry_id, disabled_by=None)
        except Exception:  # noqa: BLE001
            _LOGGER.debug("presence re-enable failed", exc_info=True)
    return True
