from pathlib import Path
import sys

import rpgmard

if len(sys.argv) != 3:
    sys.exit("Usage: python basic.py Game.rgss3a selection.rgss3a")

archive = bytearray(Path(sys.argv[1]).read_bytes())
first = next(iter(rpgmard.decrypt_in_place(archive)), None)
if first is None or not first.path_components():
    sys.exit("Missing or unsafe first entry")

print("Selected", bytes(first.path))
with open(sys.argv[2], "xb") as output:
    rpgmard.encrypt([first], rpgmard.Engine.Vxace, output)
