"""Decrypted copies of attachments, kept only while they are needed.

A file opened in another program has to exist on the disk. It is written
to a private folder of its own and removed when the vault is locked and
when the application exits.
"""

import atexit
import os
import shutil
import tempfile
from pathlib import Path

# Kinds of file that a desktop would run, not just show.
EXECUTABLE_SUFFIXES = frozenset(
    """
    .exe .com .bat .cmd .msi .msp .scr .pif .cpl .dll .lnk .url .reg .hta
    .ps1 .psm1 .vbs .vbe .js .jse .wsf .wsh .jar .py .pyw .sh .bash .run
    .desktop .appimage .app .command .appx .msix .apk .deb .rpm
    .docm .dotm .xlsm .xltm .xlam .pptm .potm .ppam .ppsm .sldm .xll .wll
    .iqy .slk .chm .jnlp .application .gadget .msc .inf .scf .ws .vb .wsc
    .ps1xml .psc1 .psd1 .appxbundle .msixbundle .iso .img .vhd .vhdx .dmg
    .pkg .rb .pl .php .cgi .bin .elf .so .dylib .pyz .pyc .pyo
    .settingcontent-ms .library-ms .search-ms
    """.split()
)

_folders: list[Path] = []


def is_executable(name: str) -> bool:
    """Tell whether a file name is of a kind that is run when opened."""
    return Path(name).suffix.lower() in EXECUTABLE_SUFFIXES


def safe_name(name: str) -> str:
    """Return a file name that cannot point outside its folder."""
    base = Path(name.replace("\\", "/")).name.strip().strip(".")
    cleaned = "".join(
        "_" if char in '<>:"|?*' or ord(char) < 32 else char for char in base
    )
    return cleaned or "attachment"


def write_copy(name: str, data: bytes) -> Path:
    """Write the data to a new private folder and return the file path."""
    folder = Path(tempfile.mkdtemp(prefix="msp-"))
    os.chmod(folder, 0o700)
    _folders.append(folder)
    path = folder / safe_name(name)
    with path.open("wb") as output:
        output.write(data)
    return path


def cleanup() -> None:
    """Remove every copy; a file still open elsewhere is left for later."""
    for folder in list(_folders):
        shutil.rmtree(folder, ignore_errors=True)
        if not folder.exists():
            _folders.remove(folder)


atexit.register(cleanup)
