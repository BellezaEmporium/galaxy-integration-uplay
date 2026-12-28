import os
import sys

import pytest

import local_client
import vdat
from local_client import LocalClient
from .cache_files import KEY_ID, dpapi_protect, encrypt, legacy_ownership, ownership

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="uses Windows encryption")


@pytest.fixture
def key(tmp_path, monkeypatch):
    appdata = tmp_path / "appdata"
    (appdata / "store").mkdir(parents=True)
    key = os.urandom(32)
    (appdata / "store" / f"{KEY_ID}.bin").write_bytes(dpapi_protect(key))
    monkeypatch.setattr(vdat, "APPDATA_PATH", appdata)
    monkeypatch.setattr(local_client, "APPDATA_PATH", appdata)
    return key


@pytest.fixture
def write(tmp_path, monkeypatch, key):
    monkeypatch.setattr(LocalClient, "_find_windows_client", lambda self: (True, str(tmp_path / "install")))

    def function(root, folder, name, data):
        path = tmp_path / root / "cache" / folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return str(path)
    return function


@pytest.mark.parametrize("payload", [b"", b"a", os.urandom(3_000_000)], ids=["empty", "short", "3 MB"])
def test_round_trip(key, payload):
    assert vdat.decrypt_vdat(encrypt(payload, key)) == payload


def test_tampered_file_is_refused(key):
    data = bytearray(encrypt(b"payload", key))
    data[-1] ^= 1

    with pytest.raises(vdat.VdatError):
        vdat.decrypt_vdat(bytes(data))


@pytest.mark.parametrize("data", [b"", b"\x0a", b"\xff" * 100, b"plain text"])
def test_garbage_is_refused(key, data):
    with pytest.raises(vdat.VdatError):
        vdat.decrypt_vdat(data)


def test_missing_key_is_refused(key, tmp_path):
    data = encrypt(b"payload", key)
    (tmp_path / "appdata" / "store" / f"{KEY_ID}.bin").unlink()

    with pytest.raises(vdat.VdatError):
        vdat.decrypt_vdat(data)


def test_unknown_version_never_reaches_the_parsers(key, write):
    write("appdata", "configuration", "configurations.vdat", encrypt(b"payload", key, version=2))

    client = LocalClient()

    assert client.configurations_accessible()
    assert client.read_config() is None


def test_encrypted_files_come_before_any_plaintext_file(key, write):
    write("appdata", "configuration", "configurations", b"outdated")
    encrypted = write("install", "configuration", "configurations.vdat", encrypt(b"current", key))

    client = LocalClient()

    assert client.configurations_path == encrypted
    assert client.read_config() == b"current"


def test_both_ownership_formats_give_the_same_content(key, write):
    client = LocalClient()
    write("install", "ownership", "user", legacy_ownership(16, 300))
    client.initialize("user")
    assert client.read_ownership() == ownership(16, 300)

    write("install", "ownership", "user.vdat", encrypt(ownership(16, 300), key))
    client.initialize("user")
    assert client.ownership_path is not None
    assert client.ownership_path.endswith(".vdat")
    assert client.was_user_logged_in
    assert client.read_ownership() == ownership(16, 300)


def test_outdated_settings_are_ignored_once_encrypted(key, write):
    write("appdata", "settings", "user", b"outdated")
    client = LocalClient()
    client.initialize("user")
    assert len(client.settings_candidates()) == 1

    write("appdata", "settings", "user.vdat", b"unknown layout")
    client.refresh()
    assert client.settings_candidates() == []


def test_changes_are_noticed_while_running(key, write):
    client = LocalClient()
    client.initialize("user")
    assert not client.ownership_changed()

    write("install", "ownership", "user", legacy_ownership(1))
    assert client.ownership_changed()
    assert not client.ownership_changed()

    # Created after the ownership file
    write("install", "configuration", "configurations", b"plaintext")
    assert client.ownership_changed()
    assert not client.ownership_changed()

    # Ubisoft Connect was updated and moved to the encrypted format
    write("appdata", "ownership", "user.vdat", encrypt(ownership(1), key))
    assert client.ownership_changed()
    ownership_path = client.ownership_path
    assert isinstance(ownership_path, str)
    assert ownership_path.endswith(".vdat")
