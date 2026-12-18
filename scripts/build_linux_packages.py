"""Build the .deb and .rpm packages of the application (Linux).

Usage, on Linux, after ``python scripts/build_app.py``::

    python scripts/build_linux_packages.py

``dist/`` receives ``my-secure-passwords_<version>_amd64.deb`` (Debian,
Ubuntu, Linux Mint, MX Linux, Pop!_OS and Zorin OS) and
``my-secure-passwords-<version>-1.x86_64.rpm`` (Fedora). Both put the
application in ``/opt/my-secure-passwords`` and add a ``my-secure-passwords``
command, a menu entry and the icon. Needs ``dpkg-deb`` and ``rpmbuild``
(``sudo apt-get install rpm`` on Ubuntu). Nothing is installed by this script.
"""

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME = "My Secure Passwords"
SLUG = "my-secure-passwords"
DIST = ROOT / "dist" / NAME
OPT = f"/opt/{SLUG}"
SUMMARY = "Password manager with an encrypted vault"
HOMEPAGE = "https://mysecurepasswords.aplicativoia.online/"
MAINTAINER = (
    "My Secure Passwords <support@mysecurepasswords.aplicativoia.online>"
)

DESKTOP_ENTRY = f"""[Desktop Entry]
Type=Application
Name={NAME}
Comment={SUMMARY}
Exec={SLUG}
Icon={SLUG}
Terminal=false
Categories=Utility;Security;
StartupWMClass={NAME}
"""

DEB_DEPENDS = (
    "libc6 (>= 2.35), libegl1, libgl1, libglib2.0-0, libdbus-1-3, "
    "libfontconfig1, libxkbcommon0, libxkbcommon-x11-0, libxcb-cursor0, "
    "libxcb-icccm4, libxcb-image0, libxcb-keysyms1, libxcb-randr0, "
    "libxcb-render-util0, libxcb-shape0, libxcb-xinerama0, libxcb-xkb1, "
    "libxkbfile1"
)
RPM_REQUIRES = (
    "mesa-libEGL mesa-libGL glib2 dbus-libs fontconfig libxkbcommon "
    "libxkbcommon-x11 xcb-util-cursor xcb-util-image xcb-util-keysyms "
    "xcb-util-renderutil xcb-util-wm libxcb libxkbfile"
)

RPM_SPEC = """\
Name: {slug}
Version: {version}
Release: 1
Summary: {summary}
License: GPL-3.0-only
URL: {homepage}
BuildArch: x86_64
AutoReqProv: no
Requires: {requires}

%description
My Secure Passwords keeps passwords, cards, documents, notes, licenses and
server keys in one vault encrypted with AES-256.

%global debug_package %{{nil}}
%global __os_install_post %{{nil}}
%define _build_id_links none
%define _binary_payload w9.gzdio

%install
cp -a {stage}/. %{{buildroot}}/

%files
{opt}
/usr/bin/{slug}
/usr/share/applications/{slug}.desktop
/usr/share/icons/hicolor/256x256/apps/{slug}.png
%license {opt}/LICENSE.md
"""


def version_of_app() -> str:
    """Return the application version."""
    sys.path.insert(0, str(ROOT / "src"))
    from my_secure_passwords.config import APP_VERSION

    return APP_VERSION


def stage_tree(stage: Path) -> None:
    """Lay out the files as they will be on the installed system."""
    shutil.rmtree(stage, ignore_errors=True)
    app = stage / OPT.lstrip("/")
    shutil.copytree(DIST, app, symlinks=True)
    shutil.copy(ROOT / "LICENSE.md", app / "LICENSE.md")
    (stage / "usr" / "bin").mkdir(parents=True)
    (stage / "usr" / "bin" / SLUG).symlink_to(f"{OPT}/{NAME}")
    apps = stage / "usr" / "share" / "applications"
    apps.mkdir(parents=True)
    (apps / f"{SLUG}.desktop").write_text(DESKTOP_ENTRY, encoding="utf-8")
    icons = stage / "usr" / "share" / "icons" / "hicolor" / "256x256" / "apps"
    icons.mkdir(parents=True)
    shutil.copy(
        ROOT / "assets" / "img" / "app_icon.png", icons / f"{SLUG}.png"
    )
    for path in [app, *app.rglob("*")]:
        if path.is_symlink():
            continue
        if path.is_dir():
            path.chmod(0o755)
        else:
            executable = path.stat().st_mode & 0o111
            path.chmod(0o755 if executable else 0o644)


def build_deb(stage: Path, version: str) -> Path:
    """Write the .deb package."""
    control = stage / "DEBIAN"
    control.mkdir()
    size = sum(f.stat().st_size for f in stage.rglob("*") if f.is_file())
    (control / "control").write_text(
        f"Package: {SLUG}\nVersion: {version}\nSection: utils\n"
        f"Priority: optional\nArchitecture: amd64\n"
        f"Installed-Size: {size // 1024}\nDepends: {DEB_DEPENDS}\n"
        f"Maintainer: {MAINTAINER}\nHomepage: {HOMEPAGE}\n"
        f"Description: {SUMMARY}\n"
        " My Secure Passwords keeps passwords, cards, documents, notes,\n"
        " licenses and server keys in one vault encrypted with AES-256.\n",
        encoding="utf-8",
    )
    target = ROOT / "dist" / f"{SLUG}_{version}_amd64.deb"
    subprocess.run(
        ["dpkg-deb", "--root-owner-group", "--build", str(stage), str(target)],
        check=True,
    )
    shutil.rmtree(control)
    return target


def build_rpm(stage: Path, version: str) -> Path:
    """Write the .rpm package."""
    top = ROOT / "build" / "rpm"
    shutil.rmtree(top, ignore_errors=True)
    for folder in ("SPECS", "RPMS", "BUILD", "BUILDROOT"):
        (top / folder).mkdir(parents=True)
    spec = top / "SPECS" / f"{SLUG}.spec"
    spec.write_text(
        RPM_SPEC.format(
            slug=SLUG,
            version=version,
            summary=SUMMARY,
            homepage=HOMEPAGE,
            requires=RPM_REQUIRES,
            stage=stage,
            opt=OPT,
        ),
        encoding="utf-8",
    )
    subprocess.run(
        ["rpmbuild", "-bb", "--define", f"_topdir {top}", str(spec)],
        check=True,
    )
    built = next((top / "RPMS").rglob("*.rpm"))
    target = ROOT / "dist" / built.name
    shutil.copy(built, target)
    return target


def main() -> int:
    """Build both packages."""
    if sys.platform != "linux":
        raise SystemExit("The Linux packages are built on Linux")
    if not (DIST / NAME).is_file():
        raise SystemExit("Run scripts/build_app.py first")
    version = version_of_app()
    stage = ROOT / "build" / "packages" / "root"
    stage_tree(stage)
    rpm = build_rpm(stage, version)
    deb = build_deb(stage, version)
    print(f"Built {deb}\nBuilt {rpm}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
