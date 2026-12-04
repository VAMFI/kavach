"""Module entrypoint for `python3 -m kavach`."""

from __future__ import annotations

import sys

from kavach.cli import main

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
