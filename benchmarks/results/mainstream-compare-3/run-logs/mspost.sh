#!/bin/bash
# Mainstream scoring after the final units: judge, quality, replay (every binary), then the summary.
set -u
for s in judge quality replay; do
  echo "=== $s $(date -Is) load $(cut -d' ' -f1-3 /proc/loadavg)"
  PEER_CPU=20 bash /mnt/c/zb12-rebase/ms.sh py 20-23 runner.py $s
done
echo "=== summarize $(date -Is)"
bash /mnt/c/zb12-rebase/ms.sh py 20-23 summarize.py
echo "mspost exit $? $(date -Is)"
