"""Tests of the private copies of attached files.

Every temporary folder is created inside ``tmp_path``, so the real temporary
folder of the user is never touched.
"""

import os
import stat
from collections.abc import Iterator
from pathlib import Path

import pytest

from my_secure_passwords.utils import temp_files


@pytest.fixture
def folders(tmp_path: Path, monkeypatch) -> Iterator[Path]:
    """Create the copies inside ``tmp_path`` and forget older copies."""
    counter = iter(range(1, 10_000))

    def fake_mkdtemp(prefix: str = "", **kwargs) -> str:
        folder = tmp_path / f"{prefix}{next(counter)}"
        folder.mkdir()
        return str(folder)

    monkeypatch.setattr(temp_files.tempfile, "mkdtemp", fake_mkdtemp)
    monkeypatch.setattr(temp_files, "_folders", [])
    yield tmp_path


# Executable kinds


@pytest.mark.parametrize(
    "name",
    [
        "setup.exe",
        "RUN.BAT",
        "script.ps1",
        "Install.MSI",
        "launch.desktop",
        "tool.Sh",
        "app.APPIMAGE",
        "package.msix",
        "macro.vbs",
    ],
)
def test_programs_and_scripts_are_executable(name):
    assert temp_files.is_executable(name)


@pytest.mark.parametrize(
    "name",
    [
        "notes.txt",
        "photo.PNG",
        "report.pdf",
        "archive.zip",
        "README",
        "exe",
        "setup.exe.txt",
    ],
)
def test_documents_are_not_executable(name):
    assert not temp_files.is_executable(name)


# Safe file names


@pytest.mark.parametrize(
    "name, expected",
    [
        ("report.pdf", "report.pdf"),
        ("../../etc/passwd", "passwd"),
        ("..\\..\\windows\\evil.exe", "evil.exe"),
        ("C:\\Users\\someone\\note.txt", "note.txt"),
        ('a<b>c:d|e?f*g"h.txt', "a_b_c_d_e_f_g_h.txt"),
        ("bad\x01name.txt", "bad_name.txt"),
        ("  spaced.txt  ", "spaced.txt"),
        ("...", "attachment"),
        ("..", "attachment"),
        ("", "attachment"),
        ("   ", "attachment"),
        ("relatório.pdf", "relatório.pdf"),
    ],
)
def test_safe_name_keeps_a_plain_file_name(name, expected):
    assert temp_files.safe_name(name) == expected


@pytest.mark.parametrize(
    "name", ["../../x", "..\\..\\x", "/etc/x", "C:\\x", "a/b/c.txt"]
)
def test_safe_name_never_contains_a_separator_or_a_parent(name):
    result = temp_files.safe_name(name)
    assert "/" not in result
    assert "\\" not in result
    assert result not in ("", ".", "..")


# Writing the copies


def test_copy_is_written_in_a_new_folder(folders: Path):
    path = temp_files.write_copy("notes.txt", b"content")
    assert path.name == "notes.txt"
    assert path.read_bytes() == b"content"
    assert path.parent.parent == folders


def test_copy_name_cannot_point_outside_its_folder(folders: Path):
    path = temp_files.write_copy("../../escape.txt", b"x")
    assert path.name == "escape.txt"
    assert path.parent.parent == folders
    assert not (folders / "escape.txt").exists()


def test_each_copy_gets_its_own_folder(folders: Path):
    first = temp_files.write_copy("same.txt", b"1")
    second = temp_files.write_copy("same.txt", b"2")
    assert first.parent != second.parent
    assert first.read_bytes() == b"1"
    assert second.read_bytes() == b"2"


@pytest.mark.skipif(os.name == "nt", reason="POSIX permissions only")
def test_folder_of_a_copy_is_private_on_posix(folders: Path):
    path = temp_files.write_copy("a.txt", b"x")
    assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700


# Removing the copies


def test_cleanup_removes_every_copy(folders: Path):
    first = temp_files.write_copy("a.txt", b"1")
    second = temp_files.write_copy("b.txt", b"2")
    temp_files.cleanup()
    assert not first.exists()
    assert not first.parent.exists()
    assert not second.parent.exists()
    assert temp_files._folders == []


def test_cleanup_twice_is_harmless(folders: Path):
    temp_files.write_copy("a.txt", b"1")
    temp_files.cleanup()
    temp_files.cleanup()
    assert temp_files._folders == []


def test_copy_that_cannot_be_removed_is_kept_for_a_later_cleanup(
    folders: Path, monkeypatch
):
    path = temp_files.write_copy("a.txt", b"1")
    real_rmtree = temp_files.shutil.rmtree
    blocked = [True]

    def rmtree(folder, ignore_errors=False):
        if not blocked[0]:
            real_rmtree(folder, ignore_errors=ignore_errors)

    monkeypatch.setattr(temp_files.shutil, "rmtree", rmtree)
    temp_files.cleanup()
    assert path.exists()
    assert len(temp_files._folders) == 1

    blocked[0] = False
    temp_files.cleanup()
    assert not path.parent.exists()
    assert temp_files._folders == []


@pytest.mark.parametrize(
    "name", ["a.docm", "b.XLSM", "c.pptm", "d.chm", "e.iso", "f.php"]
)
def test_macro_and_image_files_are_never_opened(name):
    assert temp_files.is_executable(name)
