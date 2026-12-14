"""PyInstaller entry for the lite (command line) build."""

import os
import sys

from hexforge_map.cli import main

if __name__ == "__main__":
    args = sys.argv[1:]
    if not args and getattr(sys, "frozen", False) and os.name == "nt" and sys.stdin and sys.stdin.isatty():
        # Double-clicked in Explorer: show how to use it instead of flashing a window shut.
        print("HexForge Map (command line)\n")
        print("  hexforge-map scan C:\\path\\to\\your\\app --open\n")
        print("Run it from a terminal (cmd or PowerShell). For the app with a window, use HexForgeMap.exe.")
        input("\nPress Enter to close")
        sys.exit(0)
    sys.exit(main(args))
