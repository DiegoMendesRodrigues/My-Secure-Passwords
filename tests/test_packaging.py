"""The packaging scripts: the pieces that do not need a build."""

import importlib.util
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest

SCRIPTS = Path(__file__).parents[1] / "scripts"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_msix_manifest_is_well_formed_and_escapes_values(tmp_path) -> None:
    build = _load("build_msix")
    build.write_manifest(tmp_path, 'A.B"C', "CN=Ana & Co", "Ana & <Co>")
    root = ET.parse(tmp_path / "AppxManifest.xml").getroot()
    ns = {
        "m": "http://schemas.microsoft.com/appx/manifest/foundation/windows10"
    }
    identity = root.find("m:Identity", ns)
    assert identity.get("Name") == 'A.B"C'
    assert identity.get("Publisher") == "CN=Ana & Co"
    assert root.find("m:Properties/m:PublisherDisplayName", ns).text == (
        "Ana & <Co>"
    )
    languages = {r.get("Language") for r in root.iter() if r.get("Language")}
    assert languages == set(build.LANGUAGES)


def test_msix_version_has_four_numbers_and_ends_in_zero() -> None:
    build = _load("build_msix")
    parts = build.version_of_app().split(".")
    assert len(parts) == 4 and parts[3] == "0"
    assert all(part.isdigit() for part in parts)


def test_msix_asks_only_for_full_trust() -> None:
    build = _load("build_msix")
    assert build.MANIFEST.count("<rescap:Capability") == 1
    assert 'Name="runFullTrust"' in build.MANIFEST


@pytest.mark.parametrize("name", ["build_app", "build_msix", "build_linux"])
def test_build_scripts_import_without_building(name: str) -> None:
    assert callable(_load(name).main)


def test_linux_installer_never_removes_an_empty_path() -> None:
    linux = _load("build_linux")
    script = linux.INSTALL_SCRIPT
    assert "set -eu" in script
    assert 'rm -rf "$app"' in script
    # Both branches set the folder before it is removed.
    assert script.index("app=") < script.index('rm -rf "$app"')
    assert 'Exec="@APP@/' in linux.DESKTOP_ENTRY
