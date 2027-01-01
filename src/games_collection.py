import logging as log
from definitions import GameStatus, UbisoftGame


def _name_key(name):
    """Compare names without case, spacing, punctuation or trademark signs"""
    return ''.join(c for c in name.casefold() if c.isalnum())


def _is_local_only(game):
    return bool((game.install_id or game.launch_id)
                and not (game.space_id or game.product_id or game.activation_id))


def _is_catalog_game(game):
    return bool(game.space_id)

class GamesCollection(list):

    def get_local_games(self):
        local_games = []
        for game in self:
            if game.status in [GameStatus.Installed, GameStatus.Running]:
                local_games.append(game)
        return local_games

    def append(self, _):
        raise AssertionError('Method not available. Use extend')

    def find(self, game: UbisoftGame):
        for existing in self:
            matching_product_id = game.product_id and game.product_id == existing.product_id
            matching_game_id = any((
                game.space_id and game.space_id == existing.space_id,
                game.install_id and game.install_id == existing.install_id,
                game.launch_id and game.launch_id == existing.launch_id,
                game.launch_id and game.launch_id == existing.install_id,
                game.install_id and game.install_id == existing.launch_id,
            ))
            if matching_product_id or matching_game_id:
                if (
                    game.space_id
                    and existing.space_id
                    and game.space_id != existing.space_id
                ):
                    log.warning(
                        "Refusing product-ID merge with conflicting space IDs: %s / %s",
                        existing.space_id,
                        game.space_id,
                    )
                    continue
                return existing
        return self._find_by_name(game)

    def _find_by_name(self, game: UbisoftGame):
        """Link legacy local records to catalog records by normalized name."""
        if game.name == "Unknown":
            return None
        for existing in self:
            if ((_is_local_only(game) and _is_catalog_game(existing))
                    or (_is_catalog_game(game) and _is_local_only(existing))):
                key = _name_key(game.name)
                if key and _name_key(existing.name) == key:
                    return existing
        return None

    def _extend_existing_game_entry(self, game: UbisoftGame) -> bool:
        existing = self.find(game)
        if existing is None:
            return False

        if game.space_id and existing.space_id and game.space_id == existing.space_id:
            if (game.launch_id and existing.launch_id and game.launch_id != existing.launch_id) or (
                    game.install_id and existing.install_id and game.install_id != existing.install_id):
                log.info(
                    "Game merge id mismatch: name=%r space_id=%s remote=%s/%s local=%s/%s",
                    existing.name, game.space_id, existing.launch_id, existing.install_id,
                    game.launch_id, game.install_id)

        incoming_legacy = _is_local_only(game) and bool(existing.space_id)
        existing_legacy = _is_local_only(existing) and bool(game.space_id)

        if incoming_legacy:
            if game.install_id:
                existing.install_id = game.install_id
            if game.launch_id and not existing.launch_id:
                existing.launch_id = game.launch_id
        elif existing_legacy:
            if game.launch_id:
                existing.launch_id = game.launch_id
            if game.install_id and not existing.install_id:
                existing.install_id = game.install_id
        elif (game.install_id and game.launch_id
                and game.install_id != game.launch_id
                and existing.install_id == existing.launch_id):
            log.debug(f"Updating ids for {existing.name}: launch={game.launch_id} install={game.install_id}")
            existing.install_id = game.install_id
            existing.launch_id = game.launch_id

        if game.install_id and not existing.install_id:
            log.debug(f"Filling install/launch id for {existing.name}")
            existing.install_id = game.install_id
            existing.launch_id = game.launch_id

        if game.space_id and not existing.space_id:
            log.debug(f"Filling space_id for {existing.name}: {game.space_id}")
            existing.space_id = game.space_id

        if game.product_id and not existing.product_id:
            existing.product_id = game.product_id

        if game.status is not GameStatus.Unknown and existing.status is GameStatus.Unknown:
            log.debug(f"Filling status for {existing.name}: {game.status}")
            existing.status = game.status

        if game.owned is True and not existing.owned:
            log.debug(f"Marking {existing.name} as owned")
            existing.owned = True

        if game.activation_id and not existing.activation_id:
            log.debug(f"Filling activation_id for {existing.name}: {game.activation_id}")
            existing.activation_id = game.activation_id

        for attribute in ('path', 'special_registry_path', 'exe', 'third_party_id'):
            value = getattr(game, attribute)
            existing_value = getattr(existing, attribute)
            if value and not existing_value:
                setattr(existing, attribute, value)
            elif value and existing_value != value:
                log.info(
                    "Game merge local metadata mismatch: name=%r field=%s existing=%r incoming=%r",
                    existing.name, attribute, existing_value, value)

        if game.type != existing.type and game.type.name != 'New':
            existing.type = game.type

        return True

    def enrich_local_games(self, games, source_path) -> set[str]:
        enriched_game_ids = set()
        for game in games:
            if self._extend_existing_game_entry(game):
                existing = self.find(game)
                log.info(
                    "Enriched remote game from local configuration: name=%r space_id=%s launcher_id=%s source=%s",
                    existing.name if existing else game.name,
                    existing.space_id if existing else None,
                    existing.launch_id if existing else None,
                    source_path,
                )
                if existing is not None:
                    enriched_game_ids.add(existing.space_id or existing.launch_id)
            else:
                log.info(
                    "Local configuration has no matching entitlement: name=%r ids=%s/%s source=%s",
                    game.name, game.launch_id, game.install_id, source_path)
        return enriched_game_ids

    def extend(self, games) -> None:
        spaces   = {g.space_id   for g in self if g.space_id}
        installs = {g.install_id for g in self if g.install_id}
        launches = {g.launch_id  for g in self if g.launch_id}

        for game in games:
            already_known = (
                (game.space_id   and game.space_id   in spaces)   or
                (game.install_id and game.install_id in installs)  or
                (game.launch_id  and game.launch_id  in launches)  or
                (game.launch_id  and game.launch_id  in installs)  or
                (game.install_id and game.install_id in launches)
            )

            # A known id is not enough: two space ids may share the same PC game id
            already_known = already_known or self._find_by_name(game) is not None

            if not already_known or not self._extend_existing_game_entry(game):
                if game.name == "Unknown":
                    log.debug(f"Skipping unnamed game {game.space_id}/{game.launch_id}")
                    continue
                if game.space_id:   spaces.add(game.space_id)
                if game.install_id: installs.add(game.install_id)
                if game.launch_id:  launches.add(game.launch_id)
                log.debug(
                    "Adding %s [space_id=%s launcher_id=%s install_id=%s]",
                    game.name, game.space_id, game.launch_id, game.install_id,
                )
                super().append(game)

    def __getitem__(self, key):
        if type(key) == int:
            return super().__getitem__(key)
        elif type(key) == str:
            for i in self:
                if key in (i.launch_id, i.space_id, i.install_id):
                    return i
            raise KeyError(f'No game with id: {key}')
        else:
            raise TypeError(f'Excpected str or int, got {type(key)}')

    def get(self, key):
        try:
            return self.__getitem__(key)
        except (KeyError, TypeError):
            return None
