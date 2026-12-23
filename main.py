"""PyInstaller & source entry point for ApexPPPoEGuard."""

import os
import sys

# Ensure src/ is importable when launched directly from source
if not getattr(sys, "frozen", False):
    src_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)

from apex_pppoe_guard.app import main

if __name__ == "__main__":
    sys.exit(main())
