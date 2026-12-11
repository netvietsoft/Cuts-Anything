#!/bin/bash
# Second scan (exact commits around the three status changes), then the dev build, Linux suite and fast gate.
bash /mnt/c/zb9-macho/scripts/scan.sh 1c718fe 34e0cee 73cddf6 08bbc51 8615dc7
python3 /mnt/c/zb9-macho/scripts/bisect_check.py 0785c52 c739691 5328da3 2075dcd 0aa12a8 af356c1 2>&1 | cut -c1-330
bash /mnt/c/zb9-macho/scripts/dev.sh fb50fac build tests gate
