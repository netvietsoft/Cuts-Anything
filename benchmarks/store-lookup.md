# Warm function lookup check

The store's durable per-address lookup index was measured on WSL2 with a Linux `/tmp` filesystem and an AMD Ryzen 9 9950X3D. The fixture held 1,024 valid synthetic manifest generations for one address. Twenty fresh debug CLI processes queried mixed compatible instruction budgets from 200000 through 200019 with the OS cache warm. The same artifact ID was returned before and after the index change. Median elapsed process time fell from 30.11 ms to 2.46 ms. The first indexed lookup, including the full verification scan and index fill, took 36.04 ms.

At 5,000 generations, the old lookup failed because of its 4,096-candidate cap. The indexed version completed a cold scan in 142.15 ms and then answered warm queries in a 2.54 ms median. These measurements include fresh CLI process startup; they are synthetic store microbenchmarks, not end-to-end reverse-engineering timings or Ghidra comparisons. New constrained budgets incompatible with the preferred graph still need one scan. A new generation invalidates the cached selection.

The [harness protocol](harness.md) defines the broader comparison still required. These synthetic store measurements do not establish a peer speed rank; see [evidence status](evidence-status.md).
