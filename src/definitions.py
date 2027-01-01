import sys
from dataclasses import dataclass
from enum import Enum
from typing import Optional
import psutil as psutil

from galaxy.api.types import LocalGameState, LocalGame, Game, LicenseInfo, LicenseType

# GOG's database has no usable entry for these space ids
WRONG_SPACE_IDS = frozenset({
    "d5af62ba-2ffe-40a3-977a-43dc494b8e23",  # Splinter Cell (Tom Clancy's Splinter Cell)
    "3008f7f0-250e-44d8-b35c-b30dc21a39c0",  # The Settlers Online (seen as TSO)
    "f1b3ed7c-774c-4662-8110-f0293305f2e8",  # Heroes of Might & Magic II (GOG sees it as HOMM 2 Gold Edition)
})


class System(Enum):
    WINDOWS = 1
    MACOS = 2
    LINUX = 3

if sys.platform == 'win32':
    SYSTEM = System.WINDOWS
elif sys.platform == 'darwin':
    SYSTEM = System.MACOS


class GameType(Enum):
    New = "New"
    Legacy = "Legacy"
    Steam = "Steam"
    Origin = "Origin"


class GameStatus(Enum):
    Unknown = "Unknown"
    NotInstalled = "NotInstalled"
    Installed = "Installed"
    Running = "Running"


GameStatusTranslator = {
    GameStatus.Unknown: LocalGameState.None_,
    GameStatus.NotInstalled: LocalGameState.None_,
    GameStatus.Installed: LocalGameState.Installed,
    GameStatus.Running: LocalGameState.Installed | LocalGameState.Running
}


class ProcessType(Enum):
    Launcher = "Launcher"
    Game = "Game"


@dataclass
class UbisoftGame:
    space_id: str
    launch_id: str
    install_id: str
    third_party_id: str
    name: str
    path: str
    type: GameType
    special_registry_path: str
    exe: str
    status: GameStatus
    owned: Optional[bool]
    activation_id: str
    product_id: str = ""
    considered_for_sending: bool = False

    @property
    def galaxy_id(self):
        # GOG's database maps these space ids to the wrong game
        if self.space_id in WRONG_SPACE_IDS and self.launch_id:
            return self.launch_id
        return self.space_id or self.launch_id

    def as_local_game(self):
        status = self.status if self.status is not None else GameStatus.Unknown
        return LocalGame(self.galaxy_id, GameStatusTranslator[status])

    def as_galaxy_game(self):
        return Game(self.galaxy_id, self.name, [], LicenseInfo(LicenseType.SinglePurchase))


def get_game_status_key(game: UbisoftGame) -> str:
    return game.install_id or game.launch_id or game.space_id

@dataclass
class WatchedProcess:
    process: psutil.Process
    timeout: float
    type: ProcessType
    game: Optional[UbisoftGame]

