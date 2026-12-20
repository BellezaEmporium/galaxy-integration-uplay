from definitions import SYSTEM, System

from consts import UBISOFT_REGISTRY_LAUNCHER, APPDATA_PATH, UBISOFT_WOW6432_REGISTRY_LAUNCHER
import os
import logging as log

if SYSTEM == System.WINDOWS:
    import winreg
    import ctypes


class LocalClient(object):
    def __init__(self):
        self.last_modification_times = None
        self.configurations_path = None
        self.ownership_path = None
        self.settings_path = None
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
        if self.configurations_path is None:
            return False
        else:
            return os.access(self.configurations_path, os.R_OK)

    def __read_file(self, filepath):
        try:
            with open(filepath, 'rb') as f:
                return f.read()
        except (FileExistsError, OSError, IOError) as e:
            log.warning(f'file not found [{e}]')
            return None

    def read_config(self):
        return self.__read_file(self.configurations_path)

    def read_ownership(self):
        return self.__read_file(self.ownership_path)

    def read_settings(self):
        return self.__read_file(self.settings_path)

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
    def _find_existing_file(candidates, description):
        for candidate in candidates:
            if os.access(candidate, os.F_OK):
                log.info('Using %s file: %s', description, candidate)
                return candidate
        log.warning('No %s file found in: %s', description, candidates)
        return None

    def refresh(self):
        if SYSTEM == System.MACOS:
            return

        exists, path = self._find_windows_client()
        if exists:
            if not self._is_installed:
                log.info('Local client installed')
                self._is_installed = True
            appdata_cache = os.path.join(APPDATA_PATH, "cache")
            registry_cache = os.path.join(path, "cache")
            # Since Ubisoft Connect 13423 cache files are encrypted and have .vdat extension
            self.configurations_path = self._find_existing_file(
                [
                    os.path.join(appdata_cache, "configuration", "configurations.vdat"),
                    os.path.join(appdata_cache, "configuration", "configurations"),
                    os.path.join(registry_cache, "configuration", "configurations.vdat"),
                    os.path.join(registry_cache, "configuration", "configurations"),
                ],
                "configurations",
            )
            # This file is only present in the launcher install path found in registry
            self.launcher_log_path = os.path.join(path, "logs", "launcher_log.txt")
            if self.user_id is not None:
                self.ownership_path = self._find_existing_file(
                    [
                        os.path.join(appdata_cache, "ownership", f"{self.user_id}.vdat"),
                        os.path.join(appdata_cache, "ownership", self.user_id),
                        os.path.join(registry_cache, "ownership", f"{self.user_id}.vdat"),
                        os.path.join(registry_cache, "ownership", self.user_id),
                    ],
                    "ownership",
                )
                # Settings .vdat cache uses a new protobuf layout that is not parsed by this plugin
                self.settings_path = self._find_existing_file(
                    [
                        os.path.join(appdata_cache, "settings", self.user_id),
                        os.path.join(registry_cache, "settings", self.user_id),
                    ],
                    "settings",
                )
        else:
            if self._is_installed:
                log.info('Local client uninstalled')
            self._is_installed = False
            self.configurations_path = None
            self.ownership_path = None
            self.settings_path = None
            self.launcher_log_path = None

    def ownership_changed(self):
        path = self.ownership_path
        if path is None:
            self.refresh()
            if self._is_installed and self.user_id is not None:
                log.warning('Ownership file path is None, uplay client might not be installed')
            return False
        try:
            stat = os.stat(path)
        except TypeError:
            log.warning('Undecided Ownership file path, uplay client might not be installed')
            self.refresh()
        except FileNotFoundError:
            log.warning(f'Ownership file at {path} path not present, user never logged in to uplay client.')
            self.refresh()
        except Exception as e:
            log.exception(f'Stating {path} has failed: {str(e)}')
            self.refresh()
        else:
            if stat.st_mtime != self.last_modification_times:
                self.last_modification_times = stat.st_mtime
                return True
        return False
