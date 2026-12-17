"""Update and compile the translations of the interface.

Run from the project root after adding or changing a ``tr()`` text:
``python scripts/i18n.py``. New texts are listed at the end; translate them
in ``assets/i18n/*.ts`` and run the script again.
"""

import shutil
import subprocess
import sys
import sysconfig
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).parents[1]
UI = ROOT / "src" / "my_secure_passwords" / "ui"
CORE = ROOT / "src" / "my_secure_passwords" / "core"
FOLDER = ROOT / "assets" / "i18n"
SOURCE_LANGUAGE = "en"
# Without the target language in the file, lupdate refuses to update it.
LANGUAGES = {
    SOURCE_LANGUAGE: "en_US",
    "pt_BR": "pt_BR",
    "pt_PT": "pt_PT",
    "es": "es_ES",
    "fr": "fr_FR",
    "de": "de_DE",
}


def sources() -> list[str]:
    """Return the files with texts, relative to the project root.

    They are listed one by one because lupdate crashes when it is given a
    folder on Windows.
    """
    files = [
        path
        for path in UI.rglob("*.py")
        if path.name not in ("__init__.py", "resources_rc.py")
    ]
    # The labels of the credential structures live in the core.
    files.append(CORE / "structures.py")
    return sorted(path.relative_to(ROOT).as_posix() for path in files)


def tool(name: str, *arguments: str) -> None:
    """Run a Qt tool installed with PySide6."""
    program = shutil.which(name, path=sysconfig.get_path("scripts"))
    subprocess.run([program, *arguments], check=True, cwd=ROOT)


def declare_language(path: Path, language: str) -> None:
    """Write the language of a file into it, creating the file if needed.

    lupdate refuses to update a file without it, and guesses Breton for a
    name ending in ``_BR``.
    """
    if path.exists():
        root = ET.parse(path).getroot()
    else:
        root = ET.Element("TS", version="2.1")
    root.set("language", language)
    save(path, root)


def save(path: Path, root: ET.Element) -> None:
    """Write a .ts file."""
    with path.open("w", encoding="utf-8", newline="\n") as output:
        output.write('<?xml version="1.0" encoding="utf-8"?>\n')
        output.write("<!DOCTYPE TS>\n")
        output.write(ET.tostring(root, encoding="unicode").rstrip() + "\n")


def copy_source_texts(path: Path) -> None:
    """Fill the English file, whose translations are the texts themselves."""
    tree = ET.parse(path)
    for message in tree.getroot().iter("message"):
        translation = message.find("translation")
        translation.text = message.findtext("source")
        translation.attrib.pop("type", None)
    save(path, tree.getroot())


def missing(path: Path) -> list[str]:
    """Return the texts of a file that still lack a translation."""
    return [
        message.findtext("source")
        for message in ET.parse(path).getroot().iter("message")
        if message.find("translation").get("type") == "unfinished"
        or not message.findtext("translation")
    ]


def main() -> int:
    """Update the .ts files and compile them into the resources."""
    FOLDER.mkdir(parents=True, exist_ok=True)
    pending = 0
    for language, target in LANGUAGES.items():
        path = FOLDER / f"{language}.ts"
        declare_language(path, target)
        tool(
            "pyside6-lupdate",
            *sources(),
            "-locations",
            "none",
            "-no-obsolete",
            "-ts",
            path.relative_to(ROOT).as_posix(),
        )
        if language == SOURCE_LANGUAGE:
            copy_source_texts(path)
        for text in missing(path):
            print(f"{language}: missing translation of {text!r}")
            pending += 1
        tool(
            "pyside6-lrelease",
            str(path),
            "-qm",
            str(FOLDER / f"{language}.qm"),
        )
    subprocess.run(
        [sys.executable, "scripts/build_resources.py"], check=True, cwd=ROOT
    )
    return 1 if pending else 0


if __name__ == "__main__":
    sys.exit(main())
