"""Pack the built application as a Linux archive (tar.gz).

Usage, on Linux, after ``python scripts/build_app.py``::

    python scripts/build_linux.py

The archive holds the application folder, a desktop entry, the icon and an
``install.sh`` that copies them under ``~/.local`` (or ``/opt`` and
``/usr/share`` with ``--system``). Nothing is installed by this script.
"""

import shutil
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "My Secure Passwords"
SLUG = "my-secure-passwords"
DIST = ROOT / "dist" / NAME

DESKTOP_ENTRY = f"""[Desktop Entry]
Type=Application
Name={NAME}
Comment=Password manager with an encrypted vault
Exec="@APP@/{NAME}"
Icon={SLUG}
Terminal=false
Categories=Utility;Security;
StartupWMClass={NAME}
"""

INSTALL_SCRIPT = f"""#!/bin/sh
# Installs {NAME} for the current user, or for everybody with --system.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
if [ "${{1:-}}" = "--system" ]; then
    app=/opt/{SLUG}; apps=/usr/share/applications
    icons=/usr/share/icons/hicolor/256x256/apps; bin=/usr/local/bin
else
    app="$HOME/.local/opt/{SLUG}"; apps="$HOME/.local/share/applications"
    icons="$HOME/.local/share/icons/hicolor/256x256/apps"
    bin="$HOME/.local/bin"
fi
mkdir -p "$app" "$apps" "$icons" "$bin"
rm -rf "$app"
cp -r "$here/app" "$app"
chmod 755 "$app/{NAME}" "$app/msp-native-host"
cp "$here/{SLUG}.png" "$icons/{SLUG}.png"
sed "s|@APP@|$app|" "$here/{SLUG}.desktop" > "$apps/{SLUG}.desktop"
ln -sf "$app/{NAME}" "$bin/{SLUG}"
echo "Installed in $app"
"""


def version_of_app() -> str:
    sys.path.insert(0, str(ROOT / "src"))
    from my_secure_passwords.config import APP_VERSION

    return APP_VERSION


def main() -> int:
    if sys.platform != "linux":
        raise SystemExit("The Linux archive is built on Linux")
    if not (DIST / NAME).is_file():
        raise SystemExit("Run scripts/build_app.py first")
    stage = ROOT / "build" / "linux" / f"{SLUG}-{version_of_app()}"
    shutil.rmtree(stage.parent, ignore_errors=True)
    stage.mkdir(parents=True)
    shutil.copytree(DIST, stage / "app")
    shutil.copy(
        ROOT / "assets" / "img" / "app_icon.png", stage / f"{SLUG}.png"
    )
    (stage / f"{SLUG}.desktop").write_text(DESKTOP_ENTRY, encoding="utf-8")
    script = stage / "install.sh"
    script.write_text(INSTALL_SCRIPT, encoding="utf-8")
    script.chmod(0o755)
    for name in ("LICENSE.md", "README.md", "INSTALL.md"):
        shutil.copy(ROOT / name, stage / name)
    archive = ROOT / "dist" / f"{SLUG}-{version_of_app()}-linux-x86_64.tar.gz"
    with tarfile.open(archive, "w:gz") as bundle:
        bundle.add(stage, arcname=stage.name)
    print(f"Built {archive}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
