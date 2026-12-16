"""Compile the icons and style sheets into a Qt resource module.

Run from the project root after changing anything in ``assets``:
``python scripts/build_resources.py``.
"""

import shutil
import subprocess
import sysconfig
from pathlib import Path

ROOT = Path(__file__).parents[1]
ASSETS = ROOT / "assets"
QRC = ASSETS / "resources.qrc"
OUTPUT = ROOT / "src" / "my_secure_passwords" / "ui" / "resources_rc.py"


def main() -> None:
    """Write the resource list and compile it."""
    lines = ["<RCC>"]
    for prefix, folder, pattern in (
        ("icons", "icons", "*.svg"),
        ("styles", "styles", "*.[qs][sv][sg]"),
        ("images", "img", "app_icon.png"),
        ("i18n", "i18n", "*.qm"),
    ):
        lines.append(f'  <qresource prefix="{prefix}">')
        for path in sorted((ASSETS / folder).glob(pattern)):
            lines.append(
                f'    <file alias="{path.name}">{folder}/{path.name}</file>'
            )
        lines.append("  </qresource>")
    lines.append("</RCC>")
    QRC.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    scripts = sysconfig.get_path("scripts")
    rcc = shutil.which("pyside6-rcc", path=scripts)
    subprocess.run([rcc, str(QRC), "-o", str(OUTPUT)], check=True)


if __name__ == "__main__":
    main()
