"""usage: heapsym.py <heapprof dump> <exe> [top N]
Symbolizes a heapprof.c dump with addr2line (inlined frames when the build has line tables) and prints
the peak's composition: by owner (rules below, first match in the stack from the allocation outward) and
the top stacks."""
import sys, subprocess, re, collections, json

dump, exe = sys.argv[1], sys.argv[2]
top = int(sys.argv[3]) if len(sys.argv) > 3 else 25
head, status, maps, sites = {}, [], [], []
mode = "head"
for line in open(dump):
    line = line.rstrip("\n")
    if line.startswith("== "):
        mode = line[3:]
        continue
    if mode == "head":
        k, v = line.split()
        head[k] = int(v)
    elif mode == "status":
        status.append(line)
    elif mode == "maps":
        maps.append(line)
    elif mode == "sites":
        p = line.split()
        sites.append((int(p[0]), int(p[1]), [int(x, 16) for x in p[2:]]))
base = None
ranges = []
import os
real = os.path.realpath(exe)
for m in maps:
    p = m.split()
    if len(p) >= 6 and os.path.realpath(p[5]) == real:
        lo, hi = (int(x, 16) for x in p[0].split("-"))
        if base is None:
            base = lo - int(p[2], 16)
        ranges.append((lo, hi))
addrs = sorted({a for _, _, fr in sites for a in fr if any(lo <= a < hi for lo, hi in ranges)})
names = {}
if addrs:
    inp = "\n".join(hex(a - base - 1) for a in addrs) + "\n"
    out = subprocess.run(["addr2line", "-f", "-i", "-C", "-a", "-e", exe], input=inp, capture_output=True, text=True).stdout
    cur = None
    lines = out.splitlines()
    i = 0
    while i < len(lines):
        if lines[i].startswith("0x"):
            cur = int(lines[i], 16) + base + 1
            names[cur] = []
            i += 1
            continue
        fn = lines[i]
        loc = lines[i + 1] if i + 1 < len(lines) else ""
        if "/library/" in loc:
            loc = "library/" + loc.split("/library/", 1)[1]
        elif "/registry/src/" in loc:
            loc = "registry/" + loc.split("/registry/src/", 1)[1].split("/", 1)[1]
        else:
            loc = re.sub(r"^.*?/b11-floor-[0-9a-z]+/src/", "", loc)
        loc = re.sub(r" \(discriminator \d+\)", "", loc)
        names[cur].append((fn, loc))
        i += 2

def stack(fr):
    out = []
    for a in fr:
        for fn, loc in names.get(a, [("?", hex(a))]):
            out.append((re.sub(r"::h[0-9a-f]{16}$", "", fn), loc))
    return out

SKIP = re.compile(r"^(alloc::|core::|<alloc::|<core::|std::|<std::|__rust|__rdl|hashbrown::|<hashbrown::|smallvec::|<smallvec::|indexmap::|<indexmap::|serde|<serde|<&mut serde|<&|<\[|<\(|__rg_|malloc|realloc|calloc|\?)")

LIB = re.compile(r"^(library/|registry/(hashbrown|smallvec|indexmap|serde))")

def owner(st):
    for fn, loc in st:
        if not SKIP.match(fn) and not LIB.match(loc):
            m = re.match(r"^(src/\S+?:\d+)", loc)
            return f"{fn}  [{m.group(1)}]" if m else fn
    return st[0][0] if st else "?"

peak = head["snapshot_live_bytes"]
print(f"# {dump}")
print(f"peak live heap {head['peak_live_bytes']/2**20:.1f} MiB; snapshot at {peak/2**20:.1f} MiB live "
      f"(sampled attribution {head['snapshot_sampled_bytes']/2**20:.1f} MiB), RSS then {head['snapshot_rss_kib']/1024:.1f} MiB "
      f"of which file-backed/shared {head['snapshot_shared_kib']/1024:.1f} MiB; {head['allocs']:,} allocations, "
      f"{head['total_alloc_bytes']/2**30:.2f} GiB allocated in total")
for s in status:
    if s.split(":")[0] in ("VmHWM", "VmRSS", "RssAnon", "RssFile", "RssShmem", "VmData", "Threads"):
        print("  " + " ".join(s.split()))
stacks = [(w, t, stack(fr)) for w, t, fr in sites]
by = collections.Counter()
for w, t, st in stacks:
    if w > 0:
        by[owner(st)] += w
print("\n## live at the peak by first non-library frame (MiB)")
for k, v in by.most_common(top):
    print(f"{v/2**20:8.2f}  {k}")
MARK = [m for m in os.environ.get("MARKERS", "").split(",") if m]
if MARK:
    bm = collections.Counter()
    for w, t, st in stacks:
        if w <= 0:
            continue
        hit = "(other)"
        # Library frames do not count: the linker folds identical generic functions, and the one
        # name that survives (`grow_one<SomeType>`) names a type of whichever module came first.
        own = [fn for fn, loc in st if not SKIP.match(fn) and not LIB.match(loc) and not loc.startswith("library/")]
        for m in MARK:
            if any(m in fn for fn in own):
                hit = m
                break
        bm[hit] += w
    print("\n## live at the peak by marker (first listed marker anywhere in the stack, MiB)")
    for k, v in bm.most_common():
        print(f"{v/2**20:8.2f}  {k}")
RULES = [r.split("=", 1) for r in os.environ.get("FILE_OWNERS", "").split(";") if "=" in r]
if RULES:
    # Owner by source file: the first rule whose pattern matches the source location (or, for
    # code outside the crate, the function name) of any frame of the stack. Function names are
    # not used for the crate's own code: inlined frames carry short names and folded generic
    # functions carry the name of an unrelated type.
    # The owner is the rule of the innermost frame that any rule matches. A stack that passes
    # through the context (OWNER_CONTEXT, "name=pattern": the graph analysis) belongs to the
    # context unless its innermost owner is one of the long-lived tables (OWNER_CONTEXT_KEEP).
    rules = [(name, re.compile(pat)) for name, pat in RULES]
    context = os.environ.get("OWNER_CONTEXT", "")
    cname, cpat = (context.split("=", 1)[0], re.compile(context.split("=", 1)[1])) if "=" in context else (None, None)
    keep = set(filter(None, os.environ.get("OWNER_CONTEXT_KEEP", "").split(";")))
    bo = collections.Counter()
    for w, t, st in stacks:
        if w <= 0:
            continue
        keys = [loc if loc.startswith("src/") else fn for fn, loc in st
                if loc.startswith("src/") or not (SKIP.match(fn) or LIB.match(loc) or loc.startswith("library/"))]
        hit = "other"
        for k in keys:
            found = next((name for name, pat in rules if pat.search(k)), None)
            if found:
                hit = found
                break
        if cpat is not None and hit not in keep and any(cpat.search(k) for k in keys):
            hit = cname
        bo[hit] += w
    print("\n## live at the peak by owner (first rule matching a frame's source file, MiB)")
    for k, v in bo.most_common():
        print(f"{v/2**20:8.2f}  {k}")
print(f"\n## top {top} stacks live at the peak")
for w, t, st in sorted(stacks, key=lambda x: -x[0])[:top]:
    print(f"\n{w/2**20:.2f} MiB live at the peak ({t/2**20:.1f} MiB allocated over the run)")
    shown = 0
    for fn, loc in st:
        if SKIP.match(fn) and shown == 0:
            continue
        print(f"    {fn}  [{loc}]")
        shown += 1
        if shown >= int(os.environ.get("DEPTH", "14")):
            break
