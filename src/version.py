__version__ = '0.62.0'
__branch__ = "galaxy-2.1"
__changelog__ = {
    "0.62.0": """
        - add a new vdat parsing method to support the new Ubisoft Connect configuration format
        - fixed an issue in which the legacy games weren't shown as expected (entitlement/configuration logic adds stuff but not enough for the external gogdb)
        - fixed a potential bug in which the games originating from the configuration would be deduped with the entitlements
        - now properly ships with a mac & windows build
    """,
    "0.61.0": """
        - fixed authentification flow due to Ubisoft removing the "ready" and "change_domain" endpoints
        - fixed a bug in which the entitlements would show the whole catalogue instead of the owned games
        - fixed a potential bug in which the games originating from the configuration would be deduped with the entitlements
        - fixed a potential bug that would occasionally drop owned games due to their configuration size not meeting expectations
    """,
    "0.60.0": """
        - full support of galaxy 2.1 (using galaxy.plugin.api v71)
        - bumped python version to 3.13
        - clean codebase, removed unused code, refactored some parts
    """,
    "0.55.7": """
        - change folder to be parsed (more up-to-date) & fixed configuration parsing [DeDovla]
        - change process hook names & websites to cater to new Ubisoft Connect structure [DeDovla]
        - more safeguards to avoid crashes
        - tests are now corresponding to the current codebase
    """,
    "0.55.6": """
        - fix old uPlay links to actually get into something
        - fix the authentification flow to properly log in & refresh tokens
        - update dependencies, bump galaxy.plugin.api to latest
        - replace all references of Ubisoft Club to Ubisoft+
        - try to fix the authentification flow to prevent not being able to log in via webauth page [using application ids]
    """,
    "0.55.5": """
        - fix parsing club games during fetching owned games; extend logging for unparsable items
    """,
    "0.55.4": """
        - hotfix fetching club games by replacing version of API endpoint
    """,
    "0.55.3": """
        - changed login window's title
        - replaced deprecated owned games endpoint
        - fix problem with doubled gametimes for some games (eg. Trackmania, Division 2)
        - remove +1h gametime fix for For Honour as it is already fixed on Ubisoft side
        - round down gametime to full minutes to better reflect Ubisoft logic
    """,
    "0.55.2": """
        - bump galaxy.plugin.api version for more stable `get_local_size`
    """,
    "0.55.1": """
        - fix potential crashes due to blocking `get_local_size` method
    """
}
