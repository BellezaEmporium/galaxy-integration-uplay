import os
import sys
import json
import tempfile
from shutil import rmtree, which, copytree

from invoke.tasks import task
from galaxy.tools import zip_folder_to_file

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

with open(os.path.join(BASE_DIR, "src", "manifest.json"), "r") as f:
    MANIFEST = json.load(f)

# PyYAML & psutil do not ship universal versions. We need to reply on that method. Sadge.
PLATFORMS = {
    "windows": "win_amd64",
    "mac_silicon": "macosx_11_0_arm64",
    "mac_classic": "macosx_10_15_x86_64"
}

if sys.platform == 'win32':
    DIST_DIR = os.environ['localappdata'] + '\\GOG.com\\Galaxy\\plugins\\installed'
elif sys.platform == 'darwin':
    DIST_DIR = os.path.realpath(os.path.expanduser("~/Library/Application Support/GOG.com/Galaxy/plugins/installed"))


@task
def build(c, output='output', ziparchive=None, platform=None):
    if platform is None:
        if sys.platform == "win32":
            platform = PLATFORMS["windows"]
        elif sys.platform == "darwin":
            platform = PLATFORMS["macos"]
        else:
            raise RuntimeError(f"Unsupported host platform: {sys.platform}")

    if platform not in PLATFORMS.values():
        raise ValueError(f"Unsupported target platform: {platform}")

    if os.path.exists(output):
        print(f'--> Removing {output} directory')
        rmtree(output)

    print('--> Flattening dependencies to temporary requirements file')
    with tempfile.NamedTemporaryFile(mode="w", delete=False) as tmp:
        c.run("pip-compile requirements/app.txt --resolver=backtracking --output-file=-", out_stream=tmp)

    print('--> Installing with pip for specific platform')

    args = [
        sys.executable, '-m', 'pip', 'install',
        '-r', tmp.name,
        '--python-version', '313',
        '--implementation', 'cp',
        '--abi', 'cp313',
        '--platform', platform,
        '--only-binary=:all:',
        '--target', output,
        '--no-compile',
        '--no-deps',
    ]

    c.run(" ".join(
        f'"{arg}"' if " " in str(arg) else str(arg)
        for arg in args
    ), echo=True)

    print('--> Copying source files')
    copytree(
        os.path.join(BASE_DIR, "src"),
        output,
        dirs_exist_ok=True,
    )

    if ziparchive is not None:
        print(f'--> Compressing to {ziparchive}')
        zip_folder_to_file(output, ziparchive)

@task
def test(c):
    c.run('pytest')


@task
def install(c):
    dist_path = os.path.join(DIST_DIR, "uplay_" + MANIFEST['guid'])
    build(c, output=dist_path)


@task
def pack(c):
    for name, platform in PLATFORMS.items():
        print(f"--> Building {name} ({platform})")
        build(
            c,
            output=f"uplay_{name}",
            ziparchive=f"{platform}.zip",
            platform=platform,
        )
        print(f"--> Removing uplay_{name}")
        rmtree(f"uplay_{name}")
