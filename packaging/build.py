"""Build the downloadable executables with PyInstaller.

    python packaging/build.py --target windows-x64

Makes two builds for the current OS and packs them into release/:

  lite  the command line tool, one small file, no window (hexforge-map / hexforge-map.exe)
  app   the desktop app with a window (HexForgeMap.exe, HexForge Map.app, hexforge-map-gui)

Run it on the OS you are building for; PyInstaller does not cross-compile.
"""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PACK = ROOT / "packaging"
DIST = ROOT / "dist"
WORK = ROOT / "build" / "pyinstaller"
RELEASE = ROOT / "release"


def version() -> str:
    ns: dict = {}
    exec((ROOT / "hexforge_map" / "__init__.py").read_text(encoding="utf-8"), ns)  # noqa: S102 - our own file
    return ns["__version__"]


def pyinstaller(*args: str) -> None:
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN",
           "--distpath", str(DIST), "--workpath", str(WORK), "--specpath", str(WORK),
           "--collect-data", "hexforge_map", *args]
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT)


def build(target: str) -> list[Path]:
    is_win, is_mac = target.startswith("windows"), target.startswith("macos")
    ver = version()
    shutil.rmtree(DIST, ignore_errors=True)
    RELEASE.mkdir(exist_ok=True)

    # lite: console, one file, no Tk
    icon = ["--icon", str(PACK / ("icon.ico" if is_win else "icon.icns"))] if (is_win or is_mac) else []
    pyinstaller("--onefile", "--console", "--name", "hexforge-map", "--exclude-module", "tkinter", *icon,
                str(PACK / "cli_entry.py"))

    # app: windowed
    if is_mac:
        pyinstaller("--onedir", "--windowed", "--name", "HexForge Map", "--icon", str(PACK / "icon.icns"),
                    "--osx-bundle-identifier", "dev.hexforgeai.map", str(PACK / "gui_entry.py"))
    elif is_win:
        pyinstaller("--onefile", "--windowed", "--name", "HexForgeMap", "--icon", str(PACK / "icon.ico"),
                    str(PACK / "gui_entry.py"))
    else:
        pyinstaller("--onefile", "--windowed", "--name", "hexforge-map-gui", str(PACK / "gui_entry.py"))

    out: list[Path] = []
    if is_win:
        for src, name in ((DIST / "hexforge-map.exe", f"hexforge-map-lite-{ver}-{target}.exe"),
                          (DIST / "HexForgeMap.exe", f"HexForgeMap-{ver}-{target}.exe")):
            dst = RELEASE / name
            shutil.copy2(src, dst)
            out.append(dst)
    elif is_mac:
        lite = RELEASE / f"hexforge-map-lite-{ver}-{target}.tar.gz"
        with tarfile.open(lite, "w:gz") as tar:
            tar.add(DIST / "hexforge-map", arcname="hexforge-map")
        app = RELEASE / f"HexForgeMap-{ver}-{target}.zip"
        # ditto keeps the bundle's symlinks and permissions intact.
        subprocess.run(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent", str(DIST / "HexForge Map.app"), str(app)],
                       check=True)
        out += [lite, app]
    else:
        lite = RELEASE / f"hexforge-map-lite-{ver}-{target}.tar.gz"
        with tarfile.open(lite, "w:gz") as tar:
            tar.add(DIST / "hexforge-map", arcname="hexforge-map")
        app = RELEASE / f"HexForgeMap-{ver}-{target}.tar.gz"
        with tarfile.open(app, "w:gz") as tar:
            tar.add(DIST / "hexforge-map-gui", arcname="hexforge-map-gui")
        out += [lite, app]
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", required=True, help="e.g. windows-x64, macos-arm64, linux-x64")
    args = ap.parse_args()
    files = build(args.target)
    sums = RELEASE / f"SHA256SUMS-{args.target}.txt"
    sums.write_text("".join(f"{hashlib.sha256(f.read_bytes()).hexdigest()}  {f.name}\n" for f in files), encoding="utf-8")
    for f in files + [sums]:
        print(f"{f.stat().st_size / 1e6:6.1f} MB  {f.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
