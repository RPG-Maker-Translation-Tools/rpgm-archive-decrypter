"""Pack a tileset from disk, without reading it into memory first."""

import sys
from pathlib import Path
from typing import BinaryIO

import rpgmard


class Tile:
    path = b"Graphics\\Tilesets\\Tileset1.png"

    def __init__(self, source: Path) -> None:
        self.source = source
        self.size = source.stat().st_size

    def open(self) -> BinaryIO:
        return self.source.open("rb")


if len(sys.argv) != 3:
    sys.exit("Usage: python pack.py Tileset1.png Tileset.rgss3a")

with open(sys.argv[2], "xb") as output:
    rpgmard.encrypt([Tile(Path(sys.argv[1]))], rpgmard.Engine.Vxace, output)
