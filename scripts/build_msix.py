"""Pack the built application into an MSIX package (Windows).

Usage, from the project root, after ``python scripts/build_app.py``::

    python scripts/build_msix.py [--publisher "CN=..."] [--identity NAME]
        [--pfx file.pfx --pfx-password-env VARIABLE]

The Microsoft Store gives the package identity name and publisher when the
product is reserved; pass them here (the defaults are placeholders that only
serve to try the package). Without ``--pfx`` the package is not signed: the
Store signs it itself, and a sideload test needs a signed one.

The vault lives in Documents, never in the package, and the files of the
browser integration are written outside of it (see docs/PACKAGING.md).
"""

import argparse
import os
import shutil
import subprocess
import sys
from pathlib import Path
from xml.sax.saxutils import quoteattr

ROOT = Path(__file__).resolve().parents[1]
NAME = "My Secure Passwords"
DIST = ROOT / "dist" / NAME
STAGE = ROOT / "build" / "msix"
LANGUAGES = ("en", "pt-BR", "pt-PT", "es", "fr", "de")
# Tile images: base name, width and height at scale 100. Each one is written
# at several scales; resources.pri lets Windows pick the right file.
TILES = {
    "StoreLogo": (50, 50),
    "Square44x44Logo": (44, 44),
    "Square71x71Logo": (71, 71),
    "Square150x150Logo": (150, 150),
    "Wide310x150Logo": (310, 150),
    "Square310x310Logo": (310, 310),
}
SCALES = (100, 125, 150, 200, 400)
# Sizes of the taskbar and Start icons (Square44x44Logo.targetsize-N).
TARGET_SIZES = (16, 20, 24, 30, 32, 36, 40, 48, 60, 64, 72, 80, 96, 256)
TILE_COLOR = "#13293D"
# Description of the application, in the languages of the package.
DESCRIPTIONS = {
    "en": "Password manager with an encrypted vault.",
    "pt-BR": "Gerenciador de senhas com cofre criptografado.",
    "pt-PT": "Gestor de palavras-passe com cofre cifrado.",
    "es": "Gestor de contraseñas con cofre cifrado.",
    "fr": "Gestionnaire de mots de passe avec coffre chiffré.",
    "de": "Passwort-Manager mit verschlüsseltem Tresor.",
}
RESW = """<?xml version="1.0" encoding="utf-8"?>
<root>
  <resheader name="resmimetype"><value>text/microsoft-resx</value></resheader>
  <resheader name="version"><value>2.0</value></resheader>
  <resheader name="reader"><value>System.Resources.ResXResourceReader, \
System.Windows.Forms, Version=4.0.0.0, Culture=neutral, \
PublicKeyToken=b77a5c561934e089</value></resheader>
  <resheader name="writer"><value>System.Resources.ResXResourceWriter, \
System.Windows.Forms, Version=4.0.0.0, Culture=neutral, \
PublicKeyToken=b77a5c561934e089</value></resheader>
  <data name="AppDescription" xml:space="preserve">
    <value>{description}</value>
  </data>
</root>
"""
MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<Package
  xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
  xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
  xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
  IgnorableNamespaces="uap rescap">
  <Identity Name={identity} Publisher={publisher} Version={version}
            ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>My Secure Passwords</DisplayName>
    <PublisherDisplayName>{publisher_name}</PublisherDisplayName>
    <Logo>Assets\\StoreLogo.png</Logo>
  </Properties>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.22000.0"
                        MaxVersionTested="10.0.26100.0" />
  </Dependencies>
  <Resources>
{resources}
  </Resources>
  <Applications>
    <Application Id="App" Executable="My Secure Passwords.exe"
                 EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="My Secure Passwords"
        Description="ms-resource:AppDescription"
        BackgroundColor="transparent"
        Square150x150Logo="Assets\\Square150x150Logo.png"
        Square44x44Logo="Assets\\Square44x44Logo.png">
        <uap:DefaultTile Wide310x150Logo="Assets\\Wide310x150Logo.png"
          Square71x71Logo="Assets\\Square71x71Logo.png"
          Square310x310Logo="Assets\\Square310x310Logo.png"
          ShortName="My Secure Passwords">
          <uap:ShowNameOnTiles>
            <uap:ShowOn Tile="square150x150Logo" />
            <uap:ShowOn Tile="wide310x150Logo" />
            <uap:ShowOn Tile="square310x310Logo" />
          </uap:ShowNameOnTiles>
        </uap:DefaultTile>
      </uap:VisualElements>
    </Application>
  </Applications>
  <Capabilities>
    <rescap:Capability Name="runFullTrust" />
  </Capabilities>
</Package>
"""


def find_sdk_tool(name: str) -> str:
    """Return the path of a Windows SDK tool, newest version first."""
    found = shutil.which(name)
    if found:
        return found
    base = Path(os.environ.get("ProgramFiles(x86)", "")) / (
        "Windows Kits/10/bin"
    )
    candidates = sorted(base.glob(f"*/x64/{name}.exe"), reverse=True)
    if not candidates:
        raise SystemExit(f"{name} not found; install the Windows 10/11 SDK")
    return str(candidates[0])


def version_of_app() -> str:
    """Return the version as four numbers, as MSIX requires."""
    sys.path.insert(0, str(ROOT / "src"))
    from my_secure_passwords.config import APP_VERSION

    parts = APP_VERSION.split(".")
    # The Store reserves a last part of 0.
    return ".".join((parts + ["0"] * 4)[:3] + ["0"])


def write_logos(folder: Path) -> None:
    """Write the tile images, at every scale, from the application icon."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QColor, QImage, QPainter

    source = QImage(
        str(ROOT / "assets" / "img" / "my_secure_password_icon.png")
    )
    folder.mkdir(parents=True, exist_ok=True)

    def icon(side: int) -> QImage:
        return source.scaled(
            side,
            side,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )

    def save(image: QImage, name: str) -> None:
        if not image.save(str(folder / name), "PNG"):
            raise SystemExit(f"Could not write {name}")

    def tile(width: int, height: int, share: float) -> QImage:
        """The icon centred on a transparent image of the given size."""
        out = QImage(width, height, QImage.Format.Format_ARGB32)
        out.fill(QColor(0, 0, 0, 0))
        side = round(min(width, height) * share)
        painter = QPainter(out)
        painter.drawImage(
            (width - side) // 2, (height - side) // 2, icon(side)
        )
        painter.end()
        return out

    for base, (width, height) in TILES.items():
        # The small logos are the icon itself; the tiles leave room for
        # the name that Start writes under it.
        share = 1.0 if width <= 50 else 0.62
        for scale in SCALES:
            save(
                tile(
                    round(width * scale / 100),
                    round(height * scale / 100),
                    share,
                ),
                f"{base}.scale-{scale}.png",
            )
    for size in TARGET_SIZES:
        image = icon(size)
        save(image, f"Square44x44Logo.targetsize-{size}.png")
        save(image, f"Square44x44Logo.targetsize-{size}_altform-unplated.png")
        save(
            image,
            f"Square44x44Logo.targetsize-{size}_altform-lightunplated.png",
        )


def write_strings(folder: Path) -> None:
    """Write the description of the application in each language."""
    for language, description in DESCRIPTIONS.items():
        target = folder / language
        target.mkdir(parents=True, exist_ok=True)
        (target / "Resources.resw").write_text(
            RESW.format(description=description), encoding="utf-8"
        )


def write_pri(stage: Path) -> None:
    """Index the logos and the strings into resources.pri.

    Only the Assets and Strings folders are indexed, from a separate copy,
    so that the files of the application do not become resources.
    """
    work = ROOT / "build" / "msix-pri"
    shutil.rmtree(work, ignore_errors=True)
    shutil.copytree(stage / "Assets", work / "Assets")
    write_strings(work / "Strings")
    shutil.copy(stage / "AppxManifest.xml", work / "AppxManifest.xml")
    config = ROOT / "build" / "priconfig.xml"
    makepri = find_sdk_tool("makepri")
    subprocess.run(
        [
            makepri,
            "createconfig",
            "/cf",
            str(config),
            "/dq",
            "en",
            "/pv",
            "10.0.0",
            "/o",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )
    # One resources.pri for a single package: no resource packages, which
    # only a bundle would install.
    text = config.read_text(encoding="utf-8")
    start, end = text.find("<packaging>"), text.find("</packaging>")
    if start != -1:
        text = text[:start] + text[end + len("</packaging>") :]
        config.write_text(text, encoding="utf-8")
    subprocess.run(
        [
            makepri,
            "new",
            "/pr",
            str(work),
            "/cf",
            str(config),
            "/mn",
            str(work / "AppxManifest.xml"),
            "/of",
            str(stage / "resources.pri"),
            "/o",
        ],
        check=True,
        stdout=subprocess.DEVNULL,
    )


def write_manifest(stage: Path, identity: str, publisher: str, name: str):
    resources = "\n".join(
        f'    <Resource Language="{code}" />' for code in LANGUAGES
    )
    (stage / "AppxManifest.xml").write_text(
        MANIFEST.format(
            identity=quoteattr(identity),
            publisher=quoteattr(publisher),
            version=quoteattr(version_of_app()),
            publisher_name=name.replace("&", "&amp;").replace("<", "&lt;"),
            resources=resources,
        ),
        encoding="utf-8",
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument(
        "--identity", default="DiegoMendesRodrigues.MySecurePasswords"
    )
    parser.add_argument("--publisher", default="CN=Diego Mendes Rodrigues")
    parser.add_argument("--publisher-name", default="Diego Mendes Rodrigues")
    parser.add_argument("--pfx", help="certificate used to sign the package")
    parser.add_argument(
        "--pfx-password-env",
        help="name of the environment variable that holds the pfx password",
    )
    parser.add_argument("--output", default=str(ROOT / "dist"))
    args = parser.parse_args()
    if sys.platform != "win32":
        raise SystemExit("MSIX packages are built on Windows")
    if not (DIST / f"{NAME}.exe").is_file():
        raise SystemExit("Run scripts/build_app.py first")
    shutil.rmtree(STAGE, ignore_errors=True)
    shutil.copytree(DIST, STAGE)
    write_logos(STAGE / "Assets")
    write_manifest(STAGE, args.identity, args.publisher, args.publisher_name)
    write_pri(STAGE)
    package = (
        Path(args.output) / f"MySecurePasswords_{version_of_app()}_x64.msix"
    )
    package.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            find_sdk_tool("makeappx"),
            "pack",
            "/d",
            str(STAGE),
            "/p",
            str(package),
            "/o",
        ],
        check=True,
    )
    if args.pfx:
        command = [
            find_sdk_tool("signtool"),
            "sign",
            "/fd",
            "SHA256",
            "/f",
            args.pfx,
        ]
        if args.pfx_password_env:
            command += ["/p", os.environ[args.pfx_password_env]]
        subprocess.run([*command, str(package)], check=True)
    print(f"Built {package}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
