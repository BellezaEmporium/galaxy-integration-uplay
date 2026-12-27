import pytest

from definitions import GameStatus
from local_client import LocalClient
from local_helper import get_game_installed_status, get_size_at_path


@pytest.mark.asyncio
async def test_empty_local_path_has_no_size():
    assert await get_size_at_path('') == 0


def test_executable_confirms_installation_without_special_registry_path(tmp_path):
    executable = tmp_path / 'example.exe'
    executable.write_bytes(b'example')

    assert get_game_installed_status(str(tmp_path), executable.name) == GameStatus.Installed


def test_local_client_candidates_require_readable_files(tmp_path):
    appdata_file = tmp_path / 'appdata-config'
    installation_file = tmp_path / 'installation-config'
    appdata_file.write_bytes(b'appdata')
    installation_file.write_bytes(b'installation')

    candidates = LocalClient._readable_candidates([
        str(appdata_file),
        str(tmp_path),
        str(installation_file),
        str(appdata_file),
        str(tmp_path / 'missing'),
    ])

    assert candidates == [str(appdata_file), str(installation_file)]