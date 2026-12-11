#!/bin/bash
# hwm.sh <zword> <label>: the expsweep inputs with ZWEXP_HWM=1 (stage marks of peak RSS rises)
export ZWEXP_HWM=1
bash /mnt/c/zb11-floor/expsweep.sh $1 $2
for f in /mnt/c/zb11-floor/res/exp-$2-*.err; do echo "== $(basename $f)"; grep HWMUP $f | tail -6; done
