"""LocalParser against synthetic binary files (configuration, ownership, settings)."""
import random

import pytest

from local_file_parser import LocalParser


def varint(value):
    out = bytearray()
    while value > 0x7F:
        out.append(value & 0x7F | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def record(install_id, launch_id, tag, payload):
    body = b"\x08" + varint(install_id) + b"\x10" + varint(launch_id) + tag + varint(len(payload)) + payload
    return b"\x0a" + varint(len(body)) + body


def game_yaml(name):
    return (f"version: 2.0\nroot:\n  name: {name}\n  space_id: space-{name}\n"
            f"  start_game:\n    online:\n      executables: []\n# {'x' * 200}\n").encode()


@pytest.fixture(autouse=True)
def no_registry(monkeypatch):
    monkeypatch.setattr("local_file_parser.get_local_game_path", lambda *_: "")


def test_parse_configuration_file():
    data = record(46, 46, b"\x1a", game_yaml("one")) + record(720, 857, b"\x1a", game_yaml("two"))

    games = list(LocalParser().parse_games(data))

    assert [(g.name, g.install_id, g.launch_id, g.space_id) for g in games] == [
        ("one", "46", "46", "space-one"), ("two", "720", "857", "space-two")]


def test_parse_ownership_payload():
    data = record(46, 46, b"\x22", b"abcd") + record(720, 857, b"\x22", b"abcd")

    assert LocalParser().get_owned_local_games(data) == [46, 720, 857]


def test_parse_settings_file():
    def entry(game_id):
        return b"\x0a" + varint(len(varint(game_id)) + 1) + b"\x08" + varint(game_id)

    favorites, hidden = entry(46) + entry(720), entry(857)
    data = b"\x0a" + varint(len(favorites)) + favorites + b"\x12" + varint(len(hidden)) + hidden

    assert LocalParser().get_game_tags(data) == ({"46", "720"}, {"857"})


@pytest.mark.parametrize("seed", range(20))
def test_random_data_does_not_crash(seed):
    data = random.Random(seed).randbytes(4096)

    list(LocalParser().parse_games(data))
    LocalParser().get_owned_local_games(data)
