import asyncio
import json
import time
import logging as log
import multiprocessing
import subprocess
import sys
import webbrowser
from urllib.parse import unquote
from typing import Any, List, AsyncGenerator, Optional


from galaxy.api.consts import Platform
from galaxy.api.jsonrpc import ApplicationError
from galaxy.api.errors import InvalidCredentials, AuthenticationRequired, AccessDenied, UnknownError, \
    UnknownBackendResponse
from galaxy.api.plugin import Plugin, create_and_run_plugin
from galaxy.api.types import Authentication, GameTime, NextStep, FriendInfo, GameLibrarySettings, \
    SubscriptionGame, Subscription, SubscriptionDiscovery

from backend import BackendClient
from local_client import LocalClient
from local_file_parser import LocalParser
from local_game_status import ProcessWatcher, GameStatusNotifier
from local_helper import get_local_game_path, get_size_at_path
from definitions import GameStatus, UbisoftGame, GameType, System, SYSTEM, get_game_status_key
from stats import find_times
from consts import AUTH_JS, OVERLAY_LOGIN_URL
from games_collection import GamesCollection
from version import __version__
from steam import is_steam_installed

if SYSTEM == System.WINDOWS:
    import ctypes


# The catalog no longer always returns "name"
CATALOG_NAME_FIELDS = ("name", "title", "gameName", "displayName", "productName", "localizedName")


class UplayPlugin(Plugin):
    def __init__(self, reader, writer, token):
        super().__init__(Platform.Uplay, __version__, reader, writer, token)
        self.client = BackendClient(self)
        self.local_client = LocalClient()
        self.cached_game_statuses = {}
        self.games_collection = GamesCollection()
        self.process_watcher = ProcessWatcher()
        self.game_status_notifier = GameStatusNotifier(self.process_watcher)
        self.game_status_notifier.launcher_log_path = self.local_client.launcher_log_path
        self.tick_count = 0
        self.updating_games = False
        self.owned_games_sent = False
        self.parsing_ubiplus_games = False
        self.parsed_local_games = False
        self._last_successful_auth = None
        self._local_games_by_key = {}
        self._refresh_task = None

    def auth_lost(self):
        self.lost_authentication()

    async def authenticate(self, stored_credentials=None):
        """Called when the plugin is started and needs to authenticate the user"""

        params = {
            "window_title": "Login | Ubisoft WebAuth",
            "window_width": 810,
            "window_height": 700,
            "start_uri": OVERLAY_LOGIN_URL,
            "end_uri_regex": r"https://galaxy\.auth\.local/ubisoft.*"
        }
        if not stored_credentials:
            return NextStep("web_session", params, js=AUTH_JS)
        try:
            user_data = await self.client.authorise_with_stored_credentials(stored_credentials)
        except (AccessDenied, AuthenticationRequired):
            raise InvalidCredentials()
        except ApplicationError:
            # Ubisoft is unreachable: the credentials may still be valid, keep them
            log.exception("Stored credentials could not be validated")
            raise
        except Exception as error:
            log.exception("Stored credential validation failed")
            raise UnknownError("Unable to validate stored credentials") from error

        if not isinstance(user_data, AuthenticationRequired):
            self.local_client.initialize(user_data['userId'])
            self.game_status_notifier.launcher_log_path = self.local_client.launcher_log_path
            self.client.set_auth_lost_callback(self.auth_lost)
            self.client.start_keepalive()
            auth = Authentication(user_data.get('userId') or '', user_data.get('username') or '')
            self._last_successful_auth = time.time()
            return auth
        else:
            return NextStep("web_session", params, js=AUTH_JS)

    async def pass_login_credentials(self, step, credentials, cookies):
        end_uri = credentials["end_uri"]
        raw = end_uri.split("#", 1)[1] if "#" in end_uri else ""
        if not raw:
            raise InvalidCredentials()
        session_data = json.loads(unquote(raw))
        user_data = {
            "ticket":           session_data["ticket"],
            "sessionId":        session_data["sessionId"],
            "userId":           session_data["userId"],
            "username":         session_data.get("nameOnPlatform", ""),
            "rememberMeTicket": session_data.get("rememberMeTicket"),
        }
        await self.client.restore_credentials(user_data, refresh_remember_me=False)
        await self.client.post_sessions()
        self.client._plugin.store_credentials(self.client.get_credentials())
        self.local_client.initialize(user_data["userId"])
        self.game_status_notifier.launcher_log_path = self.local_client.launcher_log_path
        self.client.set_auth_lost_callback(self.auth_lost)
        self.client.start_keepalive()
        self._last_successful_auth = time.time()
        return Authentication(user_data["userId"], user_data["username"])

    async def get_owned_games(self):
        if not self.client.is_authenticated():
            raise AuthenticationRequired()

        log.info("Owned-game import requested")
        already_imported = any(game.owned for game in self.games_collection)
        # Local configurations provide the names the catalog does not send
        if SYSTEM == System.WINDOWS and self.local_client.is_installed and not self._local_games_by_key:
            self._parse_local_games()
        try:
            await self._parse_entitlements()
        except Exception as e:
            log.exception(f"Parsing entitlements failed: {repr(e)}")
            if not already_imported:
                # Returning an empty or partial list would remove the user's games
                raise

        # The local request normally arrives before this one. Reconcile its
        # staged records now that entitlement/catalog records exist.
        self._reconcile_staged_local_games()
        if SYSTEM == System.WINDOWS and self.local_client.is_installed:
            self._parse_local_games()
            self._reconcile_staged_local_games()
            self._parse_local_game_ownership()
            self._adopt_installed_local_games()

        self._reconcile_ownership()

        self.owned_games_sent = True

        for game in self.games_collection:
            if game.owned:
                game.considered_for_sending = True

        owned_games = [game.as_galaxy_game() for game in self.games_collection
                   if game.owned]
        log.info("Owned-game import returning %d games", len(owned_games))
        return owned_games

    def _reconcile_ownership(self):
        for game in self.games_collection:
            if game.owned is None:
                game.owned = False

    async def _parse_subscription_games(self):
        """Parse Ubisoft+ subscription games list (vault)"""
        try:
            games_data = await self.client.get_subscription_games()
            if not games_data:
                return
            parsed = []
            for prod in games_data:
                try:
                    launch_id = str(prod.get('ubisoftConnectGameId') or prod.get('uplayGameId') or '')
                    if not launch_id:
                        continue
                    parsed.append(UbisoftGame(
                                    space_id="",
                                    launch_id=launch_id,
                                    install_id=launch_id,
                                    product_id=str(prod.get("productId") or ""),
                                    third_party_id="",
                                    name=prod.get("name") or prod.get("title") or "Unknown",
                                    path="",
                                    type=GameType.New,
                                    special_registry_path="",
                                    exe="",
                                    status=GameStatus.Unknown,
                                    owned=False,
                                    activation_id=str(prod.get("id") or ""),
                                ))
                except Exception as e:
                    log.debug(f"Skip subscription product parse error: {repr(e)}")
            if parsed:
                self.games_collection.extend(parsed)
        except Exception as e:
            log.debug(f"Subscription games parsing failed: {repr(e)}")

    def _game_name(self, catalog_game, entitlements):
        """Name from the catalog, then from the local configuration, then from the entitlement."""
        space_id = catalog_game.get("spaceId")
        local_game = self._local_games_by_key.get(space_id)
        entitlement = next((e for e in entitlements if e.get("spaceId") == space_id), {})
        for name in (*(catalog_game.get(field) for field in CATALOG_NAME_FIELDS),
                     local_game.name if local_game else None,
                     *(entitlement.get(field) for field in CATALOG_NAME_FIELDS)):
            if isinstance(name, str) and name.strip():
                return name
        log.warning("No name for space_id=%s, catalog fields: %s, entitlement fields: %s",
                    space_id, sorted(catalog_game), sorted(entitlement))
        return "Unknown"

    async def _parse_entitlements(self):
        BATCH_SIZE = 50

        if not self.parsing_ubiplus_games:
            try:
                self.parsing_ubiplus_games = True
                data = await self.client.get_entitlements()
                entitlements_data = data.get('entitlements', [])
                log.debug(f"Processing {len(entitlements_data)} total entitlements")
                games = []
                product_ids_by_space_id = {}
                for entitlement in entitlements_data:
                        try:
                            if (
                                entitlement.get("type") == "game"
                                and entitlement.get("accessLevel") == "owned"
                                and entitlement.get("source") != "subscription"
                                and entitlement.get("availability") == "playable"
                                and entitlement.get("playable") is not False
                            ):
                                games.append(entitlement)

                                space_id = entitlement.get("spaceId")
                                product_id = entitlement.get("productId")
                                if space_id and product_id is not None:
                                    product_ids_by_space_id[space_id] = str(product_id)

                        except Exception as error:
                            log.warning("Error processing entitlement: %r", error)
                            continue

                log.debug(f"Filtered {len(games)} owned games from {len(entitlements_data)} total entitlements")

                ubiplus_games = []
                batched_games = [games[i:i + BATCH_SIZE] for i in range(0, len(games), BATCH_SIZE)]
                log.debug(f"Processing {len(batched_games)} batches of up to {BATCH_SIZE} games each")

                failed_batches = 0
                for batch_index, game_batch in enumerate(batched_games):
                    try:
                        space_ids = [game['spaceId'] for game in game_batch if game.get('spaceId')]
                        if not space_ids:
                            log.debug(f"Batch {batch_index + 1}: No valid spaceIds, skipping")
                            continue

                        log.debug(f"Batch {batch_index + 1}/{len(batched_games)}: Requesting {len(space_ids)} games")
                        game_request = await self.client.get_applications(space_ids)
                        game_data = game_request.get('games', [])
                        log.debug(f"Batch {batch_index + 1}: Received {len(game_data)} games from API")

                        for game in game_data:
                            try:
                                platforms = game.get('platforms', [])
                                launch_id = ''
                                install_id = ''

                                for platform in platforms:
                                    if not isinstance(platform, dict):
                                        continue
                                    if platform.get('type') == 'PC':
                                        raw_id = (
                                            platform.get('externalGameId')
                                            or platform.get('platformGameId')
                                            or platform.get('uplayGameId')
                                            or platform.get('gameId')
                                        )
                                        if raw_id:
                                            launch_id = str(raw_id)
                                            install_id = launch_id
                                        break

                                pc_platform_exists = bool(launch_id) or any(
                                    platform.get('type') == 'PC'
                                    for platform in platforms
                                    if isinstance(platform, dict)
                                )

                                if pc_platform_exists:
                                    ubiplus_games.append(UbisoftGame(
                                        space_id=game.get("spaceId", ""),
                                        launch_id=launch_id,
                                        install_id=install_id,
                                        product_id=product_ids_by_space_id.get(game.get("spaceId"), ""),
                                        third_party_id="",
                                        name=self._game_name(game, game_batch),
                                        path="",
                                        type=GameType.New,
                                        special_registry_path="",
                                        exe="",
                                        status=GameStatus.Unknown,
                                        owned=True,
                                        activation_id="",
                                    ))
                            except Exception as e:
                                log.warning(f"Error processing game data: {e}")
                    except Exception as e:
                        log.warning(f"Batch {batch_index + 1}: Error - {repr(e)}")
                        failed_batches += 1
                        continue

                if batched_games and failed_batches == len(batched_games):
                    raise UnknownBackendResponse()

                log.info(f"Parsed {len(ubiplus_games)} PC games from Ubisoft entitlements")
                self.games_collection.extend(ubiplus_games)

            except (AttributeError, KeyError, TypeError) as e:
                log.error(f"Unknown response from Ubisoft while trying to parse games {repr(e)}")
                raise UnknownBackendResponse()
            except ApplicationError as e:
                log.error(f"Encountered exception while parsing Ubisoft games {repr(e)}")
                raise e
            finally:
                self.parsing_ubiplus_games = False
        else:
            while self.parsing_ubiplus_games:
                await asyncio.sleep(0.2)

    @staticmethod
    def _local_game_key(game):
        return game.space_id or game.install_id or game.launch_id

    @staticmethod
    def _galaxy_id(game):
        """The id sent to Galaxy, see UbisoftGame.as_local_game()"""
        return game.space_id or game.launch_id

    def _parse_local_games(self):
        candidates = self.local_client.configuration_candidates()
        if not candidates:
            log.debug("No readable Ubisoft local configuration candidates")
            return

        # Keep local records independently of entitlement import order. Do
        # not set ownership here: a configuration file is not an entitlement.
        local_games_by_key = {}
        enriched_game_ids = set()
        for configuration_path in candidates:
            try:
                configuration_data = self.local_client.read_config(configuration_path)
                if not configuration_data:
                    log.warning("Ignoring empty or unreadable Ubisoft configuration: %s", configuration_path)
                    continue
                games = list(LocalParser().parse_games(configuration_data))
                log.info("Parsed %d local games from %s", len(games), configuration_path)
                for game in games:
                    key = self._local_game_key(game)
                    if key:
                        # Candidates are sorted, the most trustworthy comes first
                        local_games_by_key.setdefault(key, game)
                enriched_game_ids.update(self.games_collection.enrich_local_games(games, configuration_path))
            except Exception as error:
                log.exception("Cannot parse Ubisoft configuration %s: %r", configuration_path, error)
        self._local_games_by_key = local_games_by_key

        for game in self.games_collection:
            game_id = game.space_id or game.launch_id
            if game_id and game_id not in enriched_game_ids:
                log.info(
                    "Remote entitlement has no matching local configuration: name=%r space_id=%s",
                    game.name, game.space_id)

    def _reconcile_staged_local_games(self):
        if not self._local_games_by_key:
            return

        staged_games = list(self._local_games_by_key.values())
        merged = self.games_collection.enrich_local_games(
            staged_games, "staged local configuration")
        log.info("Reconciled %d/%d staged local games with entitlement games",
                 len(merged), len(staged_games))

    def _parse_local_game_ownership(self):
        """Import the owned games that Ubisoft's entitlements cannot describe.

        Entitlements are looked up by space id and remain authoritative for every
        game that has one. Older games have none: the ownership file is the only
        proof that the user owns them."""
        for ownership_path in self.local_client.ownership_candidates():
            ownership_data = self.local_client.read_ownership(ownership_path)
            if not ownership_data:
                log.warning("Ignoring empty or unreadable Ubisoft ownership file: %s", ownership_path)
                continue

            ownership_records = {str(record) for record in LocalParser().get_owned_local_games(ownership_data)}
            legacy_games = []
            for game in self._local_games_by_key.values():
                if not game.space_id and ownership_records & {game.install_id, game.launch_id}:
                    game.owned = True
                    legacy_games.append(game)
            self.games_collection.extend(legacy_games)
            log.info("Read %d ownership records from %s, %d of them are games without space id",
                     len(ownership_records), ownership_path, len(legacy_games))
            return

    def _adopt_installed_local_games(self):
        """Track installed games that are not owned (e.g. Ubisoft+) so that they can be launched.

        They stay out of the owned games."""
        for game in list(self._local_games_by_key.values()):
            if self.games_collection.find(game):
                continue
            if game.status not in (GameStatus.Installed, GameStatus.Running):
                # Let the background thread notice a later installation
                self.game_status_notifier.update_game(game)
                game.status = self.game_status_notifier.statuses.get(get_game_status_key(game), game.status)
            if game.status in (GameStatus.Installed, GameStatus.Running):
                if game.owned is None:
                    game.owned = False
                self.games_collection.extend([game])

    def _update_games(self):
        self.updating_games = True
        try:
            self._parse_local_games()
            self._reconcile_staged_local_games()
            self._parse_local_game_ownership()
            self._adopt_installed_local_games()
        finally:
            self.updating_games = False

    def _update_local_games_status(self):
        cached_statuses = self.cached_game_statuses
        if cached_statuses is None:
            return

        self._adopt_installed_local_games()

        for game in self.games_collection:
            try:
                self.game_status_notifier.update_game(game)
                status_key = self._galaxy_id(game)
                if game.status != cached_statuses[status_key]:
                    log.info(f"Game {game.name} path changed: updating status from {cached_statuses[status_key]} to {game.status}")
                    self.update_local_game_status(game.as_local_game())
                    self.cached_game_statuses[status_key] = game.status
            except KeyError:
                self.game_status_notifier.update_game(game)
                ''' If a game wasn't previously in a cache then and it appears with an installed or running status
                 it most likely means that client was just installed '''
                if game.status in [GameStatus.Installed, GameStatus.Running]:
                    self.update_local_game_status(game.as_local_game())
                self.cached_game_statuses[self._galaxy_id(game)] = game.status

    if SYSTEM == System.WINDOWS:
        async def get_local_games(self):
            self._parse_local_games()

            local_games = []
            # Import installed games even when Galaxy asks before authentication.
            # Remote records are enriched later in get_owned_games().
            for local_game in self._local_games_by_key.values():
                # Report the id Galaxy knows when the owned game is already there
                game = self.games_collection.find(local_game) or local_game
                self.cached_game_statuses[self._galaxy_id(game)] = game.status
                if game.status in (GameStatus.Installed, GameStatus.Running):
                    local_games.append(game.as_local_game())
            self.parsed_local_games = True
            return local_games

    async def _refresh_library(self):
        """Re-read the local files, then look for games bought in the meantime.

        refresh_game_statuses() sends the new owned games to Galaxy."""
        await asyncio.get_running_loop().run_in_executor(None, self._update_games)
        if not self.owned_games_sent or not self.client.is_authenticated():
            return
        try:
            await self._parse_entitlements()
        except Exception as e:
            log.warning(f"Could not refresh the entitlements: {repr(e)}")
        else:
            self._reconcile_staged_local_games()

    async def _add_new_games(self, games):
        for game in games:
            if game.owned:
                self.add_game(game.as_galaxy_game())

    async def prepare_game_times_context(self, game_ids):
        return await self.get_playtime(game_ids)

    async def get_game_time(self, game_id, context):
        game_time = context.get(game_id)
        if game_time is None:
            raise UnknownError("Game {} not owned".format(game_id))
        return game_time

    async def get_playtime(self, game_ids):
        if not self.client.is_authenticated():
            raise AuthenticationRequired()

        games_playtime = {}
        try:
            blacklist = json.loads(self.persistent_cache.get('games_without_stats', '{}'))
            if not isinstance(blacklist, dict):
                blacklist = {}
        except (TypeError, json.JSONDecodeError):
            log.warning("Ignoring invalid games_without_stats cache")
            blacklist = {}
        current_time = int(time.time())

        for game_id in game_ids:
            if not self.games_collection.get(game_id):
                await self.get_owned_games()
                break

        for game_id in game_ids:
            try:
                expire_in = blacklist.get(game_id, 0) - current_time
                if expire_in > 0:
                    log.debug(f'Cache: No game stats for {game_id}. Recheck in {expire_in}s')
                    games_playtime[game_id] = GameTime(game_id, None, None)
                    continue

                game = self.games_collection[game_id]
                if not game.space_id:
                    games_playtime[game_id] = GameTime(game_id, None, None)
                    continue

                try:
                    response = await self.client.get_game_stats(game.space_id)
                except ApplicationError as err:
                    self._game_time_import_failure(game_id, err)
                    continue

                statscards = response.get('Statscards', None)
                if statscards is None:
                    games_playtime[game_id] = GameTime(game_id, None, None)
                    continue

                playtime, last_played = find_times(statscards, game_id)
                if playtime == 0:
                    playtime = None
                if last_played == 0:
                    last_played = None
                log.info(f'Stats for {game.name}: playtime: {playtime}, last_played: {last_played}')
                games_playtime[game_id] = GameTime(game_id, playtime, last_played)

            except Exception as e:
                log.error(f"Getting game times for game {game_id} has crashed: " + repr(e))
                self._game_time_import_failure(game_id, UnknownError())

        self.persistent_cache['games_without_stats'] = json.dumps(blacklist)
        self.push_cache()
        return games_playtime

    if SYSTEM == System.WINDOWS:
        async def launch_game(self, game_id):
            if not self.parsed_local_games:
                await self.get_local_games()
            elif not self.user_can_perform_actions():
                return

            for game in self.games_collection.get_local_games():
                if (game.space_id == game_id or game.install_id == game_id or game.launch_id == game_id) and game.status == GameStatus.Installed:
                    if game.type == GameType.Steam:
                        if is_steam_installed():
                            url = f"start steam://rungameid/{game.third_party_id}"
                        else:
                            url = f"start uplay://open/game/{game.launch_id}"
                    elif game.type == GameType.New or game.type == GameType.Legacy:
                        log.debug('Launching game')
                        self.game_status_notifier._legacy_game_launched = True
                        url = f"start uplay://launch/{game.launch_id}"
                    else:
                        log.error(f"Unsupported game type {game.name}")
                        self.open_uplay_client()
                        return

                    log.info(f"Launching game '{game.name}' by protocol: [{url}]")

                    subprocess.Popen(url, shell=True)
                    self.reset_tick_count()
                    return

            for game in self.games_collection:
                if (game.space_id == game_id or game.install_id == game_id) and game.status in [GameStatus.NotInstalled,
                                                                                                GameStatus.Unknown]:
                    log.warning("Game is not installed, installing")
                    return await self.install_game(game_id)

            log.info("Failed to launch game, launching client instead.")
            self.open_uplay_client()

    if SYSTEM == System.WINDOWS:
        async def install_game(self, game_id, retry=False):
            log.debug(self.games_collection)
            if not self.user_can_perform_actions():
                return

            for game in self.games_collection:
                game_ids = [game.space_id, game.install_id, game.launch_id]
                if (game_id in game_ids) and game.owned and game.status in [GameStatus.NotInstalled,
                                                                            GameStatus.Unknown]:
                    if game.install_id:
                        log.info(f"Installing game: {game_id}, {game}")
                        subprocess.Popen(f"start uplay://install/{game.install_id}", shell=True)
                        return
                if (game_id in game_ids) and game.status == GameStatus.Installed:
                    log.warning("Game already installed, launching")
                    return await self.launch_game(game_id)

            self.open_uplay_client()
            log.info(
                f"Did not found game with game_id: {game_id}, proper launch_id and NotInstalled status, launching client.")

    if SYSTEM == System.WINDOWS:
        async def uninstall_game(self, game_id):
            if not self.user_can_perform_actions():
                return

            for game in self.games_collection.get_local_games():
                if (game.space_id == game_id or game.launch_id == game_id) and game.status == GameStatus.Installed:
                    subprocess.Popen(f"start uplay://uninstall/{game.launch_id}", shell=True)
                    return

            self.open_uplay_client()
            log.info(
                f"Did not found game with game_id: {game_id}, proper launch_id and Installed status, launching client.")

    def user_can_perform_actions(self):
        if not self.local_client.is_installed:
            self.open_uplay_browser()
            return False
        if not self.local_client.was_user_logged_in:
            self.open_uplay_client()
            return False
        return True

    def open_uplay_client(self):
        subprocess.Popen("start uplay://", shell=True)

    def open_uplay_browser(self):
        url = 'https://www.ubisoft.com/en-us/ubisoft-connect'
        log.info(f"Opening uplay website: {url}")
        webbrowser.open(url, autoraise=True)

    def refresh_game_statuses(self):
        if not self.local_client.was_user_logged_in:
            return
        statuses = self.game_status_notifier.statuses
        new_games = []
        for game in self.games_collection:
            try:
                status = statuses[get_game_status_key(game)]
                if status == GameStatus.Installed and game.status in [GameStatus.NotInstalled,
                                                                                         GameStatus.Unknown]:
                    log.info(f"updating status for {game.name} to installed from not installed")
                    game.status = GameStatus.Installed
                    self.update_local_game_status(game.as_local_game())
                elif status == GameStatus.Installed and game.status == GameStatus.Running:
                    log.info(f"updating status for {game.name} to installed from running")
                    game.status = GameStatus.Installed
                    self.update_local_game_status(game.as_local_game())
                    asyncio.create_task(self.prevent_uplay_from_showing())
                elif status == GameStatus.Running and game.status != GameStatus.Running:
                    log.info(f"updating status for {game.name} to running")
                    game.status = GameStatus.Running
                    self.update_local_game_status(game.as_local_game())
                elif status in [GameStatus.NotInstalled, GameStatus.Unknown] and game.status not in [GameStatus.NotInstalled, GameStatus.Unknown]:
                    log.info(f"updating status for {game.name} to not installed")
                    game.status = GameStatus.NotInstalled
                    self.update_local_game_status(game.as_local_game())
            except KeyError:
                continue

            if self.owned_games_sent and game.owned and not game.considered_for_sending:
                game.considered_for_sending = True
                new_games.append(game)

        if new_games:
            asyncio.create_task(self._add_new_games(new_games))

    async def get_friends(self):
        friends = await self.client.get_friends() or {}
        return [
            FriendInfo(user_id=friend['pid'], user_name=friend.get('nameOnPlatform', ''))
            for friend in friends.get('friends', [])
            if isinstance(friend, dict) and friend.get('pid')
        ]

    async def get_subscriptions(self) -> List[Subscription]:
        sub_status = await self.client.get_subscription()
        sub_status = True if sub_status else False
        return [Subscription(subscription_name="Ubisoft+", end_time=None, owned=sub_status,
                             subscription_discovery=SubscriptionDiscovery.AUTOMATIC)]

    async def prepare_subscription_games_context(self, subscription_names: List[str]) -> Any:
        data = await self.client.get_subscription_games()
        if data:
            return [SubscriptionGame(game_title=(g.get('name') or 'Unknown'), game_id=str(g.get('ubisoftConnectGameId') or g.get('uplayGameId'))) for g in data if (g.get('ubisoftConnectGameId') or g.get('uplayGameId'))]
        return []

    async def get_subscription_games(self, subscription_name: str, context: Any) -> AsyncGenerator[List[SubscriptionGame], None]:
        yield context or []

    if SYSTEM == System.WINDOWS:
        async def prepare_local_size_context(self, game_ids: List[str]) -> Any:
            local_paths = dict()
            for game in self.games_collection:
                for requested_id in game_ids:
                    if game.launch_id == requested_id or game.space_id == requested_id:
                        local_paths[requested_id] = get_local_game_path(game.special_registry_path, game.launch_id)
            return local_paths

        async def get_local_size(self, game_id: str, context: Any) -> Optional[int]:
            if game_id in context:
                return await get_size_at_path(context[game_id])

    if SYSTEM == System.WINDOWS:
        async def launch_platform_client(self):
            if self.local_client.is_running():
                log.info("Launch platform client called but Uplay is already running")
                return
            url = "start uplay://"
            subprocess.Popen(url, shell=True)
            end_time = time.time() + 15
            while time.time() <= end_time:
                await self.prevent_uplay_from_showing(kill_attempt=False)
                await asyncio.sleep(0.05)

    if SYSTEM == System.WINDOWS:
        async def shutdown_platform_client(self):
            if self.local_client.is_installed:
                subprocess.Popen("taskkill.exe /im \"upc.exe\"", shell=True)

    if SYSTEM == System.WINDOWS:
        async def prevent_uplay_from_showing(self, kill_attempt=True):
            if not self.local_client.is_installed:
                log.info("Local client not installed")
                return
            client_popup_wait_time = 5
            check_frequency_delay = 0.02

            end_time = time.time() + client_popup_wait_time
            hwnd = ctypes.windll.user32.FindWindowW(None, "Ubisoft Connect")
            while not ctypes.windll.user32.IsWindowVisible(hwnd):
                if time.time() >= end_time:
                    log.info("Timed out post close game uplay popup")
                    break
                hwnd = ctypes.windll.user32.FindWindowW(None, "Ubisoft Connect")
                await asyncio.sleep(check_frequency_delay)
            if kill_attempt:
                await self.shutdown_platform_client()
            else:
                ctypes.windll.user32.SetForegroundWindow(hwnd)
                ctypes.windll.user32.CloseWindow(hwnd)

    if SYSTEM == System.WINDOWS:
        async def prepare_game_library_settings_context(self, game_ids):
            favorite_games = set()
            hidden_games = set()
            settings_found = False
            for settings_path in self.local_client.settings_candidates():
                settings_data = self.local_client.read_settings(settings_path)
                if not settings_data:
                    log.warning("Ignoring empty or unreadable Ubisoft settings file: %s", settings_path)
                    continue
                settings_found = True
                favorites, hidden = LocalParser().get_game_tags(settings_data)
                favorite_games.update(favorites)
                hidden_games.update(hidden)

            if not settings_found:
                return None

            library_context = {}
            for game_id in game_ids:
                try:
                    game = self.games_collection[game_id]
                except KeyError:
                    continue
                library_context[game_id] = {'favorite': game.launch_id in favorite_games,
                                            'hidden': game.launch_id in hidden_games}
            return library_context

        async def get_game_library_settings(self, game_id, context):
            log.debug(f"Context {context}")
            if not context:
                return GameLibrarySettings(game_id, None, None)
            game_library_settings = context.get(game_id)
            if game_library_settings is None:
                return GameLibrarySettings(game_id, [], False)
            return GameLibrarySettings(game_id, ['favorite'] if game_library_settings['favorite'] else [],
                                       game_library_settings['hidden'])

    def reset_tick_count(self):
        self.tick_count = 0

    def tick(self):
        if SYSTEM == System.WINDOWS:
            self.tick_count += 1
            if self.tick_count % 1 == 0:
                self.refresh_game_statuses()
            if self.tick_count % 5 == 0:
                self.game_status_notifier.launcher_log_path = self.local_client.launcher_log_path
            if self.tick_count % 9 == 0:
                self._update_local_games_status()
                # Checked in this order so that a change is not missed during an update
                if not self.updating_games:
                    if self.local_client.ownership_changed():
                        log.info('Ubisoft cache files have been changed or created. Reparsing.')
                        self._refresh_task = asyncio.create_task(self._refresh_library())
        return

    async def shutdown(self):
        log.info("Plugin shutdown.")
        await self.client.close()


def main():
    multiprocessing.freeze_support()
    create_and_run_plugin(UplayPlugin, sys.argv)


if __name__ == "__main__":
    main()