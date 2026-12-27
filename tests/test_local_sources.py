from unittest.mock import MagicMock

import plugin
from definitions import GameStatus, GameType, UbisoftGame
from games_collection import GamesCollection


def make_game(**overrides):
    game = UbisoftGame(
        space_id='space-id',
        launch_id='launch-id',
        install_id='install-id',
        third_party_id='',
        name='Example game',
        path='',
        type=GameType.New,
        special_registry_path='',
        exe='',
        status=GameStatus.Unknown,
        owned=True,
        activation_id='',
    )
    for attribute, value in overrides.items():
        setattr(game, attribute, value)
    return game


def test_local_configurations_enrich_remote_game_and_skip_orphans(create_plugin, mocker):
    uplay_plugin = create_plugin()
    uplay_plugin.games_collection.extend([make_game()])
    uplay_plugin.local_client.configuration_candidates.return_value = ['appdata', 'installation']
    uplay_plugin.local_client.read_config.side_effect = [None, b'valid-config']

    parser = MagicMock()
    parser.parse_games.return_value = [
        make_game(path='C:\\Games\\Example', exe='example.exe', status=GameStatus.Installed),
        make_game(space_id='orphan-space', launch_id='orphan-launch', install_id='orphan-install'),
    ]
    mocker.patch.object(plugin, 'LocalParser', return_value=parser)

    uplay_plugin._parse_local_games()

    assert uplay_plugin.local_client.read_config.call_args_list == [mocker.call('appdata'), mocker.call('installation')]
    assert len(uplay_plugin.games_collection) == 1
    remote_game = uplay_plugin.games_collection[0]
    assert remote_game.path == 'C:\\Games\\Example'
    assert remote_game.exe == 'example.exe'
    assert remote_game.status == GameStatus.Installed


def test_staged_local_game_enriches_later_entitlement(create_plugin, mocker):
    uplay_plugin = create_plugin()
    uplay_plugin.local_client.configuration_candidates.return_value = ['appdata']
    uplay_plugin.local_client.read_config.return_value = b'valid-config'

    local_game = make_game(
        space_id='',
        path='C:\\Games\\Example',
        exe='example.exe',
        status=GameStatus.Installed,
    )
    parser = MagicMock()
    parser.parse_games.return_value = [local_game]
    mocker.patch.object(plugin, 'LocalParser', return_value=parser)

    uplay_plugin._parse_local_games()
    uplay_plugin.games_collection = GamesCollection([make_game()])
    uplay_plugin._reconcile_staged_local_games()

    entitlement_game = uplay_plugin.games_collection[0]
    assert entitlement_game.path == 'C:\\Games\\Example'
    assert entitlement_game.exe == 'example.exe'
    assert entitlement_game.status == GameStatus.Installed