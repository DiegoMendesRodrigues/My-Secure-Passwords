"""Build the packaged application with PyInstaller (onedir).

Usage, from the project root, with the development environment active::

    python scripts/build_app.py

The result is ``dist/My Secure Passwords/`` with the application and
``msp-native-host`` (the host of the browser extension). The onedir layout
is deliberate: onefile unpacks itself to a temporary folder at every start,
which does not suit MSIX and is a common antivirus false positive.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "My Secure Passwords"


def make_icon(target: Path) -> Path:
    """Write the Windows icon (256 pixels) from the application PNG."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QImage

    source = ROOT / "assets" / "img" / "my_secure_password_icon.png"
    target.parent.mkdir(parents=True, exist_ok=True)
    image = QImage(str(source)).scaled(
        256,
        256,
        Qt.AspectRatioMode.KeepAspectRatio,
        Qt.TransformationMode.SmoothTransformation,
    )
    if not image.save(str(target), "ICO"):
        raise SystemExit("Could not write the icon")
    return target


def main() -> int:
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_resources.py")],
        check=True,
    )
    env = dict(os.environ)
    if sys.platform == "win32":
        env["MSP_ICON"] = str(make_icon(ROOT / "build" / "msp.ico"))
    shutil.rmtree(ROOT / "dist" / NAME, ignore_errors=True)
    subprocess.run(
        [
            sys.executable,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--workpath",
            str(ROOT / "build" / "pyinstaller"),
            "--distpath",
            str(ROOT / "dist"),
            str(ROOT / "scripts" / "msp.spec"),
        ],
        check=True,
        env=env,
        cwd=ROOT,
    )
    folder = ROOT / "dist" / NAME
    program = folder / (NAME + (".exe" if sys.platform == "win32" else ""))
    if not program.is_file():
        raise SystemExit(f"The build did not make {program}")
    print(f"Built {folder}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
