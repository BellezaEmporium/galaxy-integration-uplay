from definitions import SYSTEM, System

from consts import UBISOFT_REGISTRY_LAUNCHER, APPDATA_PATH, UBISOFT_WOW6432_REGISTRY_LAUNCHER
import os
import logging as log

from vdat import VdatError, decrypt_vdat, is_vdat_path

if SYSTEM == System.WINDOWS:
    import winreg
    import ctypes

# Legacy ownership files start with a signature block. The payload of the
# encrypted `.vdat` files (Ubisoft Connect 13423+) does not have it.
OWNERSHIP_SIGNATURE_SIZE = 0x108


class LocalClient(object):
    def __init__(self):
        self._watched_files = {}
        self.configurations_path = None
        self.configurations_paths = []
        self.ownership_path = None
        self.ownership_paths = []
        self.settings_path = None
        self.settings_paths = []
        self.launcher_log_path = None
        self.user_id = None
        self._is_installed = None
        self.refresh()

    def initialize(self, user_id):
        if not user_id:
            log.warning("Initialized with null user id!")
        log.info('Setting user id')
        self.user_id = user_id
        self.refresh()
        # Start tracking ownership file if exists
        self.ownership_changed()

    def ownership_accessible(self):
        if self.ownership_path is None:
            return False
        else:
            return os.access(self.ownership_path, os.R_OK)

    def settings_accessible(self):
        if self.settings_path is None:
            return False
        else:
            return os.access(self.settings_path, os.R_OK)

    def configurations_accessible(self):
        return bool(self.configuration_candidates())

    def read_file(self, filepath):
        try:
            with open(filepath, 'rb') as f:
                return f.read()
        except (FileExistsError, OSError, IOError) as e:
            log.warning(f'file not found [{e}]')
            return None

    def _read_cache(self, filepath):
        """Return the plaintext content of a cache file, or None if it cannot be used."""
        data = self.read_file(filepath)
        if not data or not is_vdat_path(filepath):
            return data
        # Trust the extension: an unknown envelope must never reach the
        # plaintext parsers.
        try:
            return decrypt_vdat(data)
        except VdatError as e:
            log.error('Cannot decrypt Ubisoft cache file %s: %s', filepath, e)
            return None

    def read_config(self, filepath=None):
        return self._read_cache(filepath or self.configurations_path)

    def read_ownership(self, filepath=None):
        filepath = filepath or self.ownership_path
        data = self._read_cache(filepath)
        if data and not is_vdat_path(filepath):
            return data[OWNERSHIP_SIGNATURE_SIZE:]
        return data

    def read_settings(self, filepath=None):
        return self.read_file(filepath or self.settings_path)

    @staticmethod
    def _readable_candidates(paths):
        return [path for path in dict.fromkeys(paths) if path and os.path.isfile(path) and os.access(path, os.R_OK)]

    def configuration_candidates(self):
        return self._readable_candidates(self.configurations_paths)

    def ownership_candidates(self):
        return self._readable_candidates(self.ownership_paths)

    def settings_candidates(self):
        return self._readable_candidates(self.settings_paths)

    @property
    def is_installed(self):
        return self._is_installed

    def is_running(self):
        return ctypes.windll.user32.FindWindowW(None, "Ubisoft Connect")

    @property
    def was_user_logged_in(self):
        if not self.ownership_path:
            return False
        return os.path.exists(self.ownership_path)

    def _find_windows_client(self):
        # You may need to try WOW6432Node as well, as Ubisoft Connect is 32-bit.
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, UBISOFT_REGISTRY_LAUNCHER, 0,
                                winreg.KEY_READ) as key:
                directory, _ = winreg.QueryValueEx(key, "InstallDir")
                return os.access(directory, os.F_OK), directory
        except OSError:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, UBISOFT_WOW6432_REGISTRY_LAUNCHER, 0,
                                winreg.KEY_READ) as key:
                directory, _ = winreg.QueryValueEx(key, "InstallDir")
                return os.access(directory, os.F_OK), directory
        except OSError:
            pass
        return False, ''

    @staticmethod
    def _split_cache_paths(install_path, folder, name):
        roots = [os.path.join(root, "cache", folder) for root in (APPDATA_PATH, install_path)]
        encrypted = [os.path.join(root, f"{name}.vdat") for root in roots]
        legacy = [os.path.join(root, name) for root in roots]
        return encrypted, legacy

    @classmethod
    def _cache_paths(cls, install_path, folder, name):
        """Every possible location of a cache file, most trustworthy first.

        Ubisoft Connect 13423+ writes encrypted `.vdat` files. An older plaintext
        file may survive the upgrade, so it always comes after both `.vdat` paths."""
        encrypted, legacy = cls._split_cache_paths(install_path, folder, name)
        return encrypted + legacy

    def refresh(self):
        if SYSTEM == System.MACOS:
            return

        exists, path = self._find_windows_client()
        if exists:
            if not self._is_installed:
                log.info('Local client installed')
                self._is_installed = True
            # Do not make additional work if the new structure is already existing.
            encrypted, legacy = self._split_cache_paths(path, "configuration", "configurations")
            self.configurations_paths = self._readable_candidates(encrypted) or legacy
            self.configurations_path = next(iter(self.configuration_candidates()), None)
            log.info('Found %d readable local configuration candidate(s)', len(self.configuration_candidates()))
            # This file is only present in the launcher install path found in registry
            self.launcher_log_path = os.path.join(path, "logs", "launcher_log.txt")
            if self.user_id is not None:
                self.ownership_paths = self._cache_paths(path, "ownership", self.user_id)
                self.ownership_path = next(iter(self.ownership_candidates()), None)
                # The layout of `settings/<user_id>.vdat` is not known yet. Once it
                # exists the plaintext file is outdated and must not be imported.
                encrypted, legacy = self._split_cache_paths(path, "settings", self.user_id)
                self.settings_paths = [] if self._readable_candidates(encrypted) else legacy
                self.settings_path = next(iter(self.settings_candidates()), None)
        else:
            if self._is_installed:
                log.info('Local client uninstalled')
            self._is_installed = False
            self.configurations_path = None
            self.configurations_paths = []
            self.ownership_path = None
            self.ownership_paths = []
            self.settings_path = None
            self.settings_paths = []
            self.launcher_log_path = None

    def ownership_changed(self):
        """Tell whether a watched cache file appeared, moved or was rewritten."""
        if not self.ownership_candidates():
            # The client may have been installed, or the user logged in, meanwhile
            self.refresh()

        self.ownership_path = next(iter(self.ownership_candidates()), None)
        self.configurations_path = next(iter(self.configuration_candidates()), None)

        watched_files = {}
        for path in (self.ownership_path, self.configurations_path):
            if path is None:
                continue
            try:
                watched_files[path] = os.stat(path).st_mtime
            except OSError as e:
                log.warning('Cannot stat %s: %r', path, e)

        changed = bool(watched_files) and watched_files != self._watched_files
        self._watched_files = watched_files
        return changed
