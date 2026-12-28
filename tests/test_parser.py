import gzip
import os

import pytest

from local_file_parser import LocalParser
from .cache_files import configuration, field, ownership

RESOURCES = os.path.join(os.path.dirname(__file__), "resources")


@pytest.fixture(autouse=True)
def no_registry(monkeypatch):
    monkeypatch.setattr("local_file_parser.get_local_game_path", lambda *_: "")


@pytest.fixture(scope="module")
def real_configuration():
    """A configuration file written by Ubisoft Connect."""
    with gzip.open(os.path.join(RESOURCES, "configurations.gz")) as f:
        return f.read()


def test_real_configuration(real_configuration):
    games = {game.install_id: game for game in LocalParser().parse_games(real_configuration)}

    assert len(games) == 73
    assert games["4"].name == "Assassin's Creed II"
    assert (games["80"].name, games["80"].launch_id) == ("Rayman Origins", "32")


def test_real_configuration_truncated_keeps_first_games(real_configuration):
    games = list(LocalParser().parse_games(real_configuration[:len(real_configuration) // 2]))

    assert 0 < len(games) < 73


@pytest.mark.parametrize("install_id", [8, 10, 16, 26, 127, 128, 2056, 2064, 16383, 16384, 66857, 2 ** 31])
def test_ids_are_decoded_exactly(install_id):
    data = configuration((install_id, install_id, "Game", "space"), (5, 6, "Next", "other"))

    games = [(game.install_id, game.launch_id) for game in LocalParser().parse_games(data)]

    assert games == [(str(install_id), str(install_id)), ("5", "6")]


@pytest.mark.parametrize("seed", range(10))
def test_random_data_never_raises(seed):
    import random
    data = random.Random(seed).randbytes(100_000)

    assert list(LocalParser().parse_games(data)) == []
    LocalParser().get_owned_local_games(data)


def test_unexpected_entry_does_not_hide_the_next_games():
    broken = b"root:\nstart_game: 1\n#" + b"-" * 80
    data = field(1, field(1, 1) + field(2, 1) + field(3, broken)) + configuration((2, 2, "Game", "space"))

    assert [game.name for game in LocalParser().parse_games(data)] == ["Game"]


def test_ownership():
    assert LocalParser().get_owned_local_games(ownership(16, 300, 66857)) == [16, 300, 66857]


def test_parse_game_sets_local_only_fields():
    game = LocalParser()._parse_game(
        {"root": {"name": "Example game", "start_game": {}}},
        install_id=4,
        launch_id=5,
    )

    assert game.owned is None
    assert game.activation_id == ""
