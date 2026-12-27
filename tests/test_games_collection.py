import pytest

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
        owned=False,
        activation_id='',
    )
    for attribute, value in overrides.items():
        setattr(game, attribute, value)
    return game


def test_extend_merges_local_metadata_into_remote_game():
    games = GamesCollection()
    games.extend([make_game()])

    games.extend([make_game(
        space_id='',
        path='C:\\Games\\Example',
        type=GameType.Legacy,
        special_registry_path='SOFTWARE\\Example',
        exe='example.exe',
        third_party_id='steam-id',
        status=GameStatus.Installed,
    )])

    assert len(games) == 1
    game = games[0]
    assert game.path == 'C:\\Games\\Example'
    assert game.type == GameType.Legacy
    assert game.special_registry_path == 'SOFTWARE\\Example'
    assert game.exe == 'example.exe'
    assert game.third_party_id == 'steam-id'
    assert game.status == GameStatus.Installed


def test_extend_merges_reversed_install_and_launch_ids():
    games = GamesCollection()
    games.extend([make_game(launch_id='launch-id', install_id='install-id')])
    games.extend([make_game(space_id='', launch_id='other-id', install_id='launch-id')])

    assert len(games) == 1


def test_extend_fills_missing_product_id():
    games = GamesCollection()
    games.extend([make_game(product_id='')])

    games.extend([make_game(product_id='product-id')])

    assert len(games) == 1
    assert games[0].product_id == 'product-id'


def test_append_raises_an_error():
    with pytest.raises(AssertionError):
        GamesCollection().append(make_game())