"""usage: floorsum.py <floordump output> <executable> [label]
The process floor from a floordump.c dump: peak RSS, anonymous and file-backed parts, the heap, the stacks,
and the executable's resident pages by ELF section (readelf -S -W)."""
import re, subprocess, sys, collections
dump, exe = sys.argv[1], sys.argv[2]
label = sys.argv[3] if len(sys.argv) > 3 else ""
brief = len(sys.argv) > 4
status, mall, smaps, pages, mode = {}, {}, [], [], None
for line in open(dump):
    line = line.rstrip("\n")
    if line.startswith("== "):
        mode = line[3:]; continue
    if mode == "status":
        k, _, v = line.partition(":"); status[k] = v.strip()
    elif mode == "mallinfo":
        k, v = line.split(); mall[k] = int(v)
    elif mode == "smaps":
        smaps.append(line)
    elif mode == "pages":
        a, b, off, perms, bits = line.split()
        pages.append((int(a, 16), int(b, 16), int(off, 16), perms, bits))
kib = lambda k: int(status.get(k, "0 kB").split()[0])
# sections by file offset
secs = []
for l in subprocess.check_output(["readelf", "-S", "-W", exe], text=True).splitlines():
    m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+([0-9a-f]+)", l)
    if m and m.group(2) != "NOBITS" and int(m.group(3), 16):
        secs.append((int(m.group(4), 16), int(m.group(5), 16), m.group(1)))
secs.sort()
res = collections.Counter(); tot = collections.Counter()
for a, b, off, perms, bits in pages:
    for i, c in enumerate(bits):
        fo = off + i * 4096
        name = "(other)"
        for so, sz, sn in secs:
            if so <= fo + 2048 < so + sz or (so < fo + 4096 and fo < so + sz):
                name = sn; break
        tot[name] += 1
        if c == "1": res[name] += 1
by = collections.Counter(); dirty = collections.Counter(); cur = None
for l in smaps:
    m = re.match(r"^[0-9a-f]+-[0-9a-f]+ (\S+) \S+ \S+ \S+\s*(.*)$", l)
    if m:
        p = m.group(2) or "[anon]"
        cur = p.split("/")[-1] if p.startswith("/") else p
    elif cur is not None and l.startswith("Rss:"):
        by[cur] += int(l.split()[1])
    elif cur is not None and l.startswith("Private_Dirty:"):
        dirty[cur] += int(l.split()[1])
sec = lambda n: res.get(n, 0) * 4
if brief:
    print(f"{label}: VmHWM {kib('VmHWM'):,}; anon {kib('RssAnon'):,} (heap in use {mall.get('in_use',0)//1024:,}, arena {mall.get('arena',0)//1024:,}, stack {by.get('[stack]',0)}, other anon {by.get('[anon]',0)}); "
          f"exe {sum(res.values())*4:,} of {sum(tot.values())*4:,} (.text {sec('.text'):,}/{tot.get('.text',0)*4:,}, .rodata {sec('.rodata'):,}, .rela.dyn {sec('.rela.dyn'):,}, .data.rel.ro {sec('.data.rel.ro'):,}, eh {sec('.eh_frame')+sec('.eh_frame_hdr')+sec('.gcc_except_table'):,}); "
          f"libs {sum(v for k, v in by.items() if '.so' in k):,}")
    sys.exit(0)
print(f"## {label} VmHWM {kib('VmHWM'):,} KiB; at exit VmRSS {kib('VmRSS'):,}, RssAnon {kib('RssAnon'):,}, RssFile {kib('RssFile'):,}; threads {status.get('Threads')}")
print(f"   heap (mallinfo2): arena {mall.get('arena',0)//1024:,} KiB, in use {mall.get('in_use',0)//1024:,}, free {mall.get('free',0)//1024:,}, mmapped chunks {mall.get('mmapped',0)//1024:,}")
print("   resident by mapping, KiB (private dirty): " + ", ".join(f"{k} {v:,} ({dirty[k]:,})" for k, v in by.most_common(9)))
print("   executable pages resident by section, KiB of section KiB: " + ", ".join(
    f"{n} {res[n]*4:,}/{tot[n]*4:,}" for n, _ in sorted(tot.items(), key=lambda kv: -res[kv[0]]) if res[n]))
print(f"   executable resident total {sum(res.values())*4:,} KiB of {sum(tot.values())*4:,}")
