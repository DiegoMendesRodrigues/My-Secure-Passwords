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
# File name, side in pixels (the logos the manifest points to).
LOGOS = {
    "StoreLogo.png": 50,
    "Square44x44Logo.png": 44,
    "Square150x150Logo.png": 150,
}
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
        Description="Password manager with an encrypted vault."
        BackgroundColor="#13293D"
        Square150x150Logo="Assets\\Square150x150Logo.png"
        Square44x44Logo="Assets\\Square44x44Logo.png">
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
    """Write the tile images from the application icon."""
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QImage

    source = QImage(
        str(ROOT / "assets" / "img" / "my_secure_password_icon.png")
    )
    folder.mkdir(parents=True, exist_ok=True)
    for file_name, side in LOGOS.items():
        scaled = source.scaled(
            side,
            side,
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
        if not scaled.save(str(folder / file_name), "PNG"):
            raise SystemExit(f"Could not write {file_name}")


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
