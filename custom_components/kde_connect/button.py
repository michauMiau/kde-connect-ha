"""Button platform: local command plus dynamic peer run-command buttons."""

from __future__ import annotations

from collections.abc import Callable

from homeassistant.components.button import ButtonEntity
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback

from . import _parse_local_commands
from .const import (
    CONF_LOCAL_COMMANDS,
    DOMAIN,
    PACKET_TYPE_FIND_MY_PHONE_REQUEST,
    PACKET_TYPE_PING,
    PACKET_TYPE_RUNCOMMAND,
)
from .entities import DeviceState, KdeEntityBase


class KdeRunCommandButton(KdeEntityBase, ButtonEntity):
    """Press to run one of this HA instance's local commands."""

    _attr_has_entity_name = True
    _attr_icon = "mdi:console"

    def __init__(
        self, peer, state: DeviceState, key: str, command: str
    ) -> None:
        super().__init__(peer, state)
        self._key = key
        self._command = command
        self._attr_name = key
        self._attr_unique_id = f"{peer.device_id}-runcommand-{key}"

    async def async_press(self) -> None:
        """Run the configured command locally."""
        await self._peer.run_local_command(self._key)


class KdePeerCommandButton(KdeEntityBase, ButtonEntity):
    """Press to run one of the peer's advertised run-commands remotely."""

    _attr_has_entity_name = True
    _attr_icon = "mdi:console"

    def __init__(self, peer, state: DeviceState, key: str, name: str) -> None:
        super().__init__(peer, state)
        self._key = key
        self._attr_name = name or key
        self._attr_unique_id = f"{peer.device_id}-remote_command-{key}"

    async def async_press(self) -> None:
        """Ask the peer to run its configured command."""
        await self._peer.run_remote_command(self._key)


class KdePingButton(KdeEntityBase, ButtonEntity):
    """Press to send a one-way ping to the peer."""

    _attr_has_entity_name = True
    _attr_icon = "mdi:bell"

    def __init__(self, peer, state: DeviceState) -> None:
        super().__init__(peer, state)
        self._attr_name = "Ping"
        self._attr_unique_id = f"{peer.device_id}-ping"

    async def async_press(self) -> None:
        """Send a ping packet to the peer."""
        await self._peer.ping()


class KdeFindButton(KdeEntityBase, ButtonEntity):
    """Press to make the peer ring and vibrate (find my phone)."""

    _attr_has_entity_name = True
    _attr_icon = "mdi:radar"

    def __init__(self, peer, state: DeviceState) -> None:
        super().__init__(peer, state)
        self._attr_name = "Find"
        self._attr_unique_id = f"{peer.device_id}-find"

    async def async_press(self) -> None:
        """Ask the peer to ring and vibrate."""
        await self._peer.find_my_phone()


async def async_setup_entry(
    hass: HomeAssistant,
    entry: ConfigEntry,
    async_add_entities: Callable[[list[ButtonEntity]], None],
) -> bool:
    """Add local buttons plus dynamic peer run-command buttons for every peer."""
    runtime = hass.data.get(DOMAIN, {}).get(entry.entry_id)
    if runtime is None:
        return False
    commands = _parse_local_commands((entry.options or {}).get(CONF_LOCAL_COMMANDS))
    entities: list[ButtonEntity] = []
    for device_id, peer in runtime["peers"].items():
        state = runtime["states"][device_id]
        if PACKET_TYPE_PING in peer.send_capabilities:
            entities.append(KdePingButton(peer, state))
        if PACKET_TYPE_FIND_MY_PHONE_REQUEST in peer.send_capabilities:
            entities.append(KdeFindButton(peer, state))
        for key, command in commands.items():
            entities.append(KdeRunCommandButton(peer, state, key, command))
        if PACKET_TYPE_RUNCOMMAND in peer.capabilities:
            added_keys: set[str] = set()

            @callback
            def _sync(_peer=peer, _state=state, _added=added_keys) -> None:
                """Add a button for each newly advertised peer command."""
                new_entities: list[KdePeerCommandButton] = []
                for key, name in _peer.commands.items():
                    if key in _added:
                        continue
                    _added.add(key)
                    new_entities.append(KdePeerCommandButton(_peer, _state, key, name))
                if new_entities:
                    async_add_entities(new_entities)

            state.add_listener(_sync)
            entry.async_on_unload(
                lambda _s=state, _cb=_sync: _s.remove_listener(_cb)
            )
            _sync()
    if entities:
        async_add_entities(entities)
    return True
