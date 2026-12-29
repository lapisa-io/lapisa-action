"""Module entrypoint for ``python3 -m lapisa_extract``."""

from __future__ import annotations

import sys

from lapisa_extract.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
