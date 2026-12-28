import logging as log
from collections.abc import Iterator
from typing import Any

import yaml

from local_helper import get_local_game_path, get_game_installed_status
from steam import get_steam_game_status
from consts import UBISOFT_CONFIGURATIONS_BLACKLISTED_NAMES
from definitions import UbisoftGame, GameType, GameStatus
from protobuf_lite import LENGTH_DELIMITED, VARINT, ProtobufError, iter_fields, read_varint

_MIN_YAML_SIZE = 64

class LocalParser:
    def __init__(self) -> None:
        self.configuration_raw: bytes | bytearray | None = None
        self.ownership_raw: bytes | bytearray | None = None
        self.settings_raw: bytes | bytearray | None = None

    @staticmethod
    def _decode_game_id(data: bytes | bytearray) -> str:
        value, _ = read_varint(data, 0, len(data))
        return str(value)

    @staticmethod
    def _iter_records(data: bytes | bytearray, description: str) -> Iterator[dict[int, Any]]:
        """Yield the records of a cache file as {field number: first value}.

        Both the configuration and the ownership file are a protobuf message
        made of repeated records:

            message Record {
                uint32 install_id = 1;
                uint32 launch_id = 2;
                bytes yaml = 3;  // configuration only
            }

        Whatever was read before a corrupted byte is kept."""
        try:
            for number, wire, value in iter_fields(data):
                if number != 1 or wire != LENGTH_DELIMITED:
                    continue
                record: dict[int, Any] = {}
                for field, field_wire, field_value in iter_fields(value):
                    if field_wire in (VARINT, LENGTH_DELIMITED):
                        record.setdefault(field, field_value)
                yield record
        except ProtobufError as e:
            log.error("The Ubisoft %s file looks corrupted, keeping what could be read: %s", description, e)

    def _parse_configuration(self) -> dict[int, tuple[int, bytes]]:
        """Return {install_id: (launch_id, yaml)}."""
        records: dict[int, tuple[int, bytes]] = {}
        for record in self._iter_records(self.configuration_raw or b"", "configuration"):
            install_id, launch_id, content = record.get(1), record.get(2), record.get(3)
            if not isinstance(install_id, int) or not isinstance(content, (bytes, bytearray)):
                continue
            if len(content) > _MIN_YAML_SIZE:
                records[install_id] = (
                    launch_id if isinstance(launch_id, int) and launch_id else install_id,
                    bytes(content),
                )
        return records

    def _parse_ownership(self) -> list[int]:
        records: list[int] = []
        for record in self._iter_records(self.ownership_raw or b"", "ownership"):
            for product_id in (record.get(1), record.get(2)):
                if isinstance(product_id, int) and product_id and product_id not in records[-2:]:
                    records.append(product_id)
        return records

    def _parse_user_settings(self) -> tuple[set[str], set[str]]:
        fav: set[str] = set()
        hidden: set[str] = set()
        try:
            for number, wire, section in iter_fields(self.settings_raw or b""):
                if wire != LENGTH_DELIMITED or number not in (1, 2):
                    continue
                target = fav if number == 1 else hidden
                for _, entry_wire, entry in iter_fields(section):
                    if entry_wire != LENGTH_DELIMITED:
                        continue
                    for _, id_wire, value in iter_fields(entry):
                        if id_wire == VARINT:
                            target.add(str(value))
        except ProtobufError as e:
            log.warning("Unreadable Ubisoft settings file: %s", e)
        return fav, hidden
    
    def _get_game_name_from_yaml(self, game_yaml: dict[str, Any]) -> str:
        root = game_yaml.get("root", {})
        game_name = root.get("name", "")

        default_localizations = game_yaml.get("localizations", {}).get("default", {})

        if game_name.lower() in UBISOFT_CONFIGURATIONS_BLACKLISTED_NAMES:
            game_name = default_localizations.get("l1", game_name)

        if game_name.lower() in UBISOFT_CONFIGURATIONS_BLACKLISTED_NAMES:
            game_name = default_localizations.get("GAMENAME", game_name)

        if game_name.lower() in UBISOFT_CONFIGURATIONS_BLACKLISTED_NAMES:
            game_name = root.get("installer", {}).get("game_identifier", game_name)

        return game_name

    def _get_steam_game_properties_from_yaml(self, game_yaml: dict[str, Any]) -> tuple[str, str]:
        start_game = game_yaml.get("root", {}).get("start_game", {})
        steam_data = start_game.get("third_party_steam") or start_game.get("steam") or {}
        path = steam_data.get("game_installation_status_register", "")
        third_party_id = steam_data.get("steam_app_id", "")
        return path, third_party_id

    def _get_registry_properties_from_yaml(self, game_yaml: dict[str, Any]) -> tuple[str, str]:
        start_game = game_yaml.get("root", {}).get("start_game", {})
        executables = start_game.get("online", {}).get("executables", [])
        if not executables:
            return "", ""

        executable = executables[0]
        registry_path = executable.get("working_directory", {}).get("register", "")
        exe = executable.get("path", {}).get("relative", "")
        special_registry_path = ""

        if "Uninstall" in registry_path and "HKEY_LOCAL_MACHINE\\" in registry_path:
            registry_path = registry_path.split("HKEY_LOCAL_MACHINE\\", 1)[1]
            registry_path = registry_path.split("\\InstallLocation", 1)[0]
            special_registry_path = registry_path

        return special_registry_path, exe

    def _parse_game(self, game_yaml: dict[str, Any], install_id: int, launch_id: int) -> UbisoftGame:
        root = game_yaml.get("root", {})

        path = ""
        space_id = ""
        third_party_id = ""
        special_registry_path = ""
        status = GameStatus.NotInstalled
        game_type = GameType.New
        exe = ""
        launch_id_str = str(launch_id)
        install_id_str = str(install_id)

        if "space_id" in root:
            space_id = root["space_id"]
        elif "crash_reporting" in root and "space_id" in root["crash_reporting"]:
            space_id = root["crash_reporting"]["space_id"]
        else:
            game_type = GameType.Legacy

        third_party_platform = root.get("third_party_platform", {})
        platform_name = third_party_platform.get("name", "").lower()

        if platform_name == "steam":
            game_type = GameType.Steam
            path, third_party_id = self._get_steam_game_properties_from_yaml(game_yaml)
            status = get_steam_game_status(path)
        elif platform_name == "origin":
            log.info("Origin game found %s", game_yaml)
        else:
            special_registry_path, exe = self._get_registry_properties_from_yaml(game_yaml)
            if not special_registry_path:
                log.info("Unable to read registry path for game %s", launch_id_str)

            path = get_local_game_path(special_registry_path, launch_id_str)
            if path:
                status = get_game_installed_status(path, exe, special_registry_path)
            if not isinstance(path, str):
                path = str(path) if path is not None else ""

        game_name = self._get_game_name_from_yaml(game_yaml)

        log.info(
            "Parsed game from configuration %s, %s, %s, %s",
            space_id, install_id_str, game_name, launch_id_str
        )

        return UbisoftGame(
            space_id=space_id,
            launch_id=launch_id_str,
            install_id=install_id_str,
            third_party_id=third_party_id,
            name=game_name,
            path=path,
            type=game_type,
            special_registry_path=special_registry_path,
            exe=exe,
            status=status,
            owned=None,
            activation_id="",
        )

    def parse_games(self, configuration_data: bytes | bytearray):
        self.configuration_raw = configuration_data

        for install_id, (launch_id, content) in self._parse_configuration().items():
            stream = content.decode("utf-8", errors="ignore")
            if "start_game" not in stream:
                continue

            # One unexpected entry must not hide all the games that follow it
            try:
                yaml_object = yaml.safe_load(stream.replace("\t", " "))
                if isinstance(yaml_object, dict) and "root" in yaml_object:
                    yield self._parse_game(yaml_object, install_id, launch_id)
            except Exception:
                log.exception("Failed to parse the configuration of install_id=%s launch_id=%s", install_id, launch_id)

    def get_owned_local_games(self, ownership_data: bytes | bytearray) -> list[int]:
        self.ownership_raw = ownership_data
        return self._parse_ownership()

    def get_game_tags(self, settings_data: bytes | bytearray) -> tuple[set[str], set[str]]:
        self.settings_raw = settings_data
        return self._parse_user_settings()