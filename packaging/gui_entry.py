"""PyInstaller entry for the desktop (GUI) build."""

import sys

from hexforge_map.gui import main

if __name__ == "__main__":
    sys.exit(main())
