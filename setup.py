#!/usr/bin/env python3
"""Install or remove the FARHAN-Shot launcher in Termux.

This compatibility installer intentionally uses only the Python standard library.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

APP_NAME = "FARHAN-Shot"
SOURCE_DIR = Path(__file__).resolve().parent
PREFIX = Path(os.environ.get("PREFIX", sys.prefix))
BIN_DIR = PREFIX / "bin"
LIB_DIR = PREFIX / "lib" / "farhan-shot"
LAUNCHER = BIN_DIR / APP_NAME

FILES = ("main.py", "pins.csv", "vulnwsc.txt")


def is_termux() -> bool:
    return str(PREFIX).startswith("/data/data/com.termux/files/usr")


def install() -> int:
    if not is_termux():
        print("This compatibility installer is intended for Termux.")
        print("On Linux, run the project directly with: python3 main.py --help")
        return 1

    missing = [name for name in FILES if not (SOURCE_DIR / name).is_file()]
    if missing:
        print("Installation aborted; required project files are missing:")
        for name in missing:
            print(f"  - {name}")
        return 1

    try:
        BIN_DIR.mkdir(parents=True, exist_ok=True)
        LIB_DIR.mkdir(parents=True, exist_ok=True)
        for name in FILES:
            shutil.copy2(SOURCE_DIR / name, LIB_DIR / name)

        launcher_text = (
            f"#!{sys.executable}\n"
            "from pathlib import Path\n"
            "import runpy\n"
            f"runpy.run_path(str(Path({str(LIB_DIR / 'main.py')!r})), run_name='__main__')\n"
        )
        LAUNCHER.write_text(launcher_text, encoding="utf-8")
        LAUNCHER.chmod(0o755)
    except OSError as exc:
        print(f"Installation failed: {exc}", file=sys.stderr)
        return 1

    print(f"Installed {APP_NAME} to {LAUNCHER}")
    print(f"Application files: {LIB_DIR}")
    print("Run: FARHAN-Shot --help")
    return 0


def uninstall() -> int:
    errors = []
    try:
        LAUNCHER.unlink(missing_ok=True)
        if LIB_DIR.exists():
            shutil.rmtree(LIB_DIR)
    except OSError as exc:
        errors.append(str(exc))

    if errors:
        print("Uninstall failed: " + "; ".join(errors), file=sys.stderr)
        return 1
    print(f"Removed {APP_NAME}")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1 or args[0] not in {"install", "uninstall"}:
        print(f"Usage: {Path(sys.argv[0]).name} [install|uninstall]", file=sys.stderr)
        return 2
    return install() if args[0] == "install" else uninstall()


if __name__ == "__main__":
    raise SystemExit(main())
