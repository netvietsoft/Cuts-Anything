"""Independent reading of the exception metadata of a PE x64 image.

Standard library only. Reads the file, not zword. For every function whose
unwind information names a language handler it says what the handler is and
decodes the language-specific data that handler defines:

  * the C scope table of __C_specific_handler (filters, __except targets,
    __finally callbacks);
  * the FH3 FuncInfo of __CxxFrameHandler3 (unwind actions, catch funclets);
  * the compressed FH4 FuncInfo of __CxxFrameHandler4 (unwind actions, catch
    funclets, catch continuation addresses);
  * the stack-cookie record of the __GSHandlerCheck family.

usage:
  eh_crosscheck.py survey <pe file>                 handler table and counts
  eh_crosscheck.py dump <pe file> <out.jsonl>       one JSON row per function
  eh_crosscheck.py compare <pe file> <zword.jsonl>  compare with a zword dump
                                                    (see NOTES.md for the dump)

Handlers are classified without a disassembler: an import thunk by the import
it jumps through, an exported routine by its export name, and the local
__GSHandlerCheck family by fixed byte prefixes of the routine and by the
direct calls (E8) inside its unwind extent. This is deliberately a different
method from zword's, which decodes and checks the instructions.
"""
import collections
import hashlib
import json
import struct
import sys

C_HANDLERS = {"__C_specific_handler", "__C_specific_handler_noexcept"}
FH3_HANDLERS = {"__CxxFrameHandler3", "__CxxFrameHandler2", "__CxxFrameHandler"}
FH4_HANDLERS = {"__CxxFrameHandler4"}


class Pe:
    def __init__(self, path):
        self.data = data = open(path, "rb").read()
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        assert data[pe:pe + 4] == b"PE\0\0", "not a PE image"
        self.machine = struct.unpack_from("<H", data, pe + 4)[0]
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        opt_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        assert struct.unpack_from("<H", data, opt)[0] == 0x20B, "PE32+ only"
        self.image_base = struct.unpack_from("<Q", data, opt + 24)[0]
        self.dirs = opt + 112
        self.sections = []
        for i in range(nsec):
            s = opt + opt_size + 40 * i
            name = data[s:s + 8].rstrip(b"\0").decode("latin1")
            vsize, va, rsize, raw = struct.unpack_from("<IIII", data, s + 8)
            flags = struct.unpack_from("<I", data, s + 36)[0]
            self.sections.append((name, va, max(vsize, rsize), raw, rsize, flags))
        self.imports = {}
        self._walk_imports(1, False)
        self._walk_imports(13, True)
        self.exports = collections.defaultdict(list)
        self.export_dll = None
        self._walk_exports()
        self._read_pdata()

    def directory(self, i):
        return struct.unpack_from("<II", self.data, self.dirs + 8 * i)

    def off(self, rva, size=1):
        for _, va, vsize, raw, rsize, _ in self.sections:
            if va <= rva < va + vsize and rva - va + size <= rsize:
                return raw + rva - va
        return None

    def executable(self, rva):
        for _, va, vsize, _, rsize, flags in self.sections:
            if va <= rva < va + vsize:
                return bool(flags & 0x20000000) and rva - va < rsize
        return False

    def read(self, rva, size):
        o = self.off(rva, size)
        return None if o is None else self.data[o:o + size]

    def u32(self, rva):
        o = self.off(rva, 4)
        if o is None:
            raise ValueError("unmapped rva 0x%x" % rva)
        return struct.unpack_from("<I", self.data, o)[0]

    def cstr(self, o):
        return self.data[o:self.data.index(b"\0", o)].decode("latin1")

    def _walk_imports(self, dir_index, delay):
        rva, _ = self.directory(dir_index)
        if not rva:
            return
        o = self.off(rva)
        data = self.data
        while o is not None:
            if delay:
                _, name_rva, _, iat_rva, int_rva = struct.unpack_from("<IIIII", data, o)
                if not name_rva:
                    break
                o += 32
            else:
                int_rva, _, _, name_rva, iat_rva = struct.unpack_from("<IIIII", data, o)
                if not name_rva and not iat_rva:
                    break
                o += 20
            dll = self.cstr(self.off(name_rva))
            t = self.off(int_rva or iat_rva)
            i = 0
            while t is not None:
                v = struct.unpack_from("<Q", data, t + 8 * i)[0]
                if not v:
                    break
                name = "#%d" % (v & 0xFFFF) if v >> 63 else self.cstr(self.off(v & 0x7FFFFFFF) + 2)
                self.imports[iat_rva + 8 * i] = (dll, name, "delay" if delay else "ordinary")
                i += 1

    def _walk_exports(self):
        rva, size = self.directory(0)
        if not rva:
            return
        o = self.off(rva)
        if o is None:
            return
        name_rva, _, nfunc, nname, funcs, names, ords = struct.unpack_from("<IIIIIII", self.data, o + 12)
        self.export_dll = self.cstr(self.off(name_rva)) if self.off(name_rva) else None
        for i in range(nname):
            n = self.cstr(self.off(self.u32(names + 4 * i)))
            ordinal = struct.unpack_from("<H", self.data, self.off(ords + 2 * i))[0]
            if ordinal < nfunc:
                target = self.u32(funcs + 4 * ordinal)
                if not rva <= target < rva + size:  # not a forwarder
                    self.exports[target].append(n)

    def _read_pdata(self):
        prva, psize = self.directory(3)
        self.pdata = []
        self.pdata_start = {}
        po = self.off(prva) if prva else None
        if po is None:
            return
        for i in range(psize // 12):
            begin, end, unwind = struct.unpack_from("<III", self.data, po + 12 * i)
            if begin:
                self.pdata.append((begin, end, unwind))
                self.pdata_start[begin] = end

    def primary_unwind(self, unwind):
        """(flags, rva of the handler word) of an unwind record that is not chained."""
        o = self.off(unwind, 4)
        ver_flags, _, count, _ = struct.unpack_from("<BBBB", self.data, o)
        return ver_flags >> 3, unwind + 4 + 2 * ((count + 1) & ~1)


def thunk_target(pe, rva):
    b = pe.read(rva, 7)
    if b is None:
        return None
    if b[:2] == b"\xff\x25":
        return rva + 6 + struct.unpack_from("<i", b, 2)[0]
    if b[:3] == b"\x48\xff\x25":
        return rva + 7 + struct.unpack_from("<i", b, 3)[0]
    return None


def direct_calls(pe, rva, end):
    """Transfers inside [rva, end), in address order: E8 rel32 calls that land
    on a known routine, E9 rel32 jumps to an import thunk (a tail call to the
    delegate), and FF 15 calls through an import slot ("slot", rva)."""
    body = pe.read(rva, end - rva) or b""
    out = []
    for i in range(len(body) - 4):
        if body[i] == 0xE8:
            target = rva + i + 5 + struct.unpack_from("<i", body, i + 1)[0]
            if target in pe.pdata_start or thunk_target(pe, target) is not None:
                out.append(target)
            elif pe.read(target, 3) == COOKIE_CHECK[0]:
                out.append(target)  # a leaf: __security_check_cookie
        elif body[i] == 0xE9:
            target = rva + i + 5 + struct.unpack_from("<i", body, i + 1)[0]
            if thunk_target(pe, target) in pe.imports:
                out.append(target)
        elif body[i:i + 2] == b"\xff\x15" and i + 6 <= len(body):
            slot = rva + i + 6 + struct.unpack_from("<i", body, i + 2)[0]
            if slot in pe.imports:
                out.append(("slot", slot))
    return out


def classify_transfer(pe, target, depth):
    if isinstance(target, tuple):
        dll, name, table = pe.imports[target[1]]
        kind = kind_of_name(name) if table == "ordinary" else None
        return {"kind": kind or "unidentified", "what": "import slot -> %s!%s" % (dll, name)}
    return classify(pe, target, depth)


GS_CHECK_HEAD = bytes.fromhex("4883ec284d8b4138488bca498bd1e8")
GS_CHECK_TAIL = bytes.fromhex("b8010000004883c428c3")
COOKIE_CHECK = (bytes.fromhex("483b0d"), bytes.fromhex("751048c1c11066f7c1ffff7501c348c1c910e9"))


def kind_of_name(name):
    if name in C_HANDLERS:
        return "c_scope"
    if name in FH3_HANDLERS:
        return "fh3"
    if name in FH4_HANDLERS:
        return "fh4"
    return None


def classify(pe, rva, depth=0):
    """Returns a dict: kind, what, and for wrappers the inner handler."""
    slot = thunk_target(pe, rva)
    if slot is not None:
        if slot in pe.imports:
            dll, name, table = pe.imports[slot]
            kind = kind_of_name(name) if table == "ordinary" else None
            return {"kind": kind or "unidentified", "what": "import thunk -> %s!%s" % (dll, name),
                    "import": [dll, name], "slot": slot}
        return {"kind": "unidentified", "what": "jmp [0x%x] (not an import slot)" % slot}
    b = pe.read(rva, 5)
    if b is None:
        return {"kind": "unidentified", "what": "outside file-backed sections"}
    if b[:1] == b"\xe9" and depth < 3:
        inner = classify(pe, rva + 5 + struct.unpack_from("<i", b, 1)[0], depth + 1)
        inner["what"] = "jmp -> " + inner["what"]
        return inner
    names = pe.exports.get(rva, [])
    for name in names:
        kind = kind_of_name(name)
        if kind:
            return {"kind": kind, "what": "export %s!%s" % (pe.export_dll, name), "export": name}
    end = pe.pdata_start.get(rva)
    label = "local code" + (" (export %s)" % ",".join(names) if names else "")
    if end is None:
        return {"kind": "unidentified", "what": label + ", no unwind row"}
    body = pe.read(rva, end - rva) or b""
    digest = hashlib.sha256(body).hexdigest()[:12]
    calls = direct_calls(pe, rva, end)
    if body.startswith(GS_CHECK_HEAD) and body[19:29] == GS_CHECK_TAIL and len(calls) == 1:
        return {"kind": "gs_check", "what": "__GSHandlerCheck (%d bytes)" % len(body),
                "gs_common": calls[0]}
    if (len(calls) == 1 and not isinstance(calls[0], tuple)
            and pe.read(calls[0], 3) == COOKIE_CHECK[0] and body.endswith(GS_CHECK_TAIL)):
        # Newer toolsets inline __GSHandlerCheckCommon: the only call is the
        # cookie comparison and the routine still ends mov eax,1; add rsp,28h; ret.
        return {"kind": "gs_check",
                "what": "__GSHandlerCheck with the cookie computation inlined (%d bytes)" % len(body)}
    if depth < 2 and len(calls) == 2 and not isinstance(calls[0], tuple):
        inner = classify_transfer(pe, calls[1], depth + 1)
        if inner["kind"] in ("c_scope", "fh3", "fh4") and "gs" not in inner:
            # The cookie record follows the scope table (SEH) or the FuncInfo
            # pointer (EH, EH4): the wrapper computes its address before the
            # first call. SEH scales the row count by 16 (shl r,4).
            scaled = b"\xc1\xe3\x04" in body or b"\xc1\xe0\x04" in body or b"\xc1\xe1\x04" in body
            if (inner["kind"] == "c_scope") == scaled:
                name = {"c_scope": "__GSHandlerCheck_SEH", "fh3": "__GSHandlerCheck_EH",
                        "fh4": "__GSHandlerCheck_EH4"}[inner["kind"]]
                return {"kind": inner["kind"], "gs": True, "gs_common": calls[0],
                        "what": "%s (%d bytes, sha256 %s) -> %s" % (name, len(body), digest, inner["what"])}
    return {"kind": "unidentified",
            "what": "%s, %d bytes, sha256 %s, %d direct calls" % (label, len(body), digest, len(calls))}


# --- language-specific data ------------------------------------------------

def decode_c_scope(pe, rva, begin, end):
    count = pe.u32(rva)
    if count > 4096:
        raise ValueError("C scope table has %d rows" % count)
    out = {"rows": count, "except_targets": [], "filters": [], "finally": []}
    for i in range(count):
        lo, hi, handler, target = struct.unpack("<IIII", pe.read(rva + 4 + 16 * i, 16))
        if not (begin <= lo < hi <= end):
            raise ValueError("C scope row %d protects 0x%x..0x%x outside its function" % (i, lo, hi))
        if target == 0:
            out["finally"].append(handler)
        else:
            out["except_targets"].append(target)
            if handler != 1:
                out["filters"].append(handler)
    out["gs_rva"] = rva + 4 + 16 * count
    return out


def decode_fh3(pe, rva):
    info = pe.u32(rva)
    magic, states, unwind, tries, try_map, ips, ip_map, help_, es, flags = struct.unpack(
        "<IIIIIIIIII", pe.read(info, 40))
    if magic not in (0x19930520, 0x19930521, 0x19930522):
        raise ValueError("FH3 magic 0x%x" % magic)
    if states > 4096 or tries > 1024:
        raise ValueError("FH3 FuncInfo counts are implausible")
    out = {"func_info": info, "states": states, "tries": tries, "unwind_actions": [], "catch_funclets": [],
           "gs_rva": rva + 4}
    for i in range(states):
        _, action = struct.unpack("<iI", pe.read(unwind + 8 * i, 8))
        if action:
            out["unwind_actions"].append(action)
    for i in range(tries):
        _, _, _, ncatch, handlers = struct.unpack("<IIIII", pe.read(try_map + 20 * i, 20))
        for j in range(ncatch):
            _, _, _, funclet, _ = struct.unpack("<IIiII", pe.read(handlers + 20 * j, 20))
            out["catch_funclets"].append(funclet)
    return out


NEG_LENGTH = [1, 2, 1, 3, 1, 2, 1, 4, 1, 2, 1, 3, 1, 2, 1, 5]
SHIFT = [25, 18, 25, 11, 25, 18, 25, 4, 25, 18, 25, 11, 25, 18, 25, 0]


class Cursor:
    def __init__(self, pe, rva):
        self.pe, self.rva = pe, rva

    def byte(self):
        v = self.pe.read(self.rva, 1)[0]
        self.rva += 1
        return v

    def rva32(self):
        v = self.pe.u32(self.rva)
        self.rva += 4
        return v

    def uint(self):
        first = self.pe.read(self.rva, 1)[0]
        length = NEG_LENGTH[first & 15]
        raw = self.pe.read(self.rva + length - 4, 4)
        self.rva += length
        return struct.unpack("<I", raw)[0] >> SHIFT[first & 15]


def decode_fh4(pe, rva, begin):
    info = pe.u32(rva)
    c = Cursor(pe, info)
    header = c.byte()
    out = {"func_info": info, "header": header, "unwind_actions": [], "catch_funclets": [],
           "continuations": [], "tries": 0, "gs_rva": rva + 4, "notes": []}
    if header & 4:
        c.uint()
    unwind = c.rva32() if header & 8 else 0
    tries = c.rva32() if header & 16 else 0
    ip_map = c.rva32()
    if header & 2:
        out["notes"].append("separated")
    elif ip_map:
        # IP-to-state map: a count, then (IP delta, state + 1) pairs.
        ips = Cursor(pe, ip_map)
        entries = ips.uint()
        if entries > 4096:
            raise ValueError("FH4 IP-to-state map has %d entries" % entries)
        for _ in range(entries):
            ips.uint(), ips.uint()
        out["ip_entries"] = entries
    if unwind:
        u = Cursor(pe, unwind)
        n = u.uint()
        if n > 4096:
            raise ValueError("FH4 unwind map has %d entries" % n)
        for _ in range(n):
            kind = u.uint() & 3
            if kind in (1, 2):
                out["unwind_actions"].append(u.rva32())
                u.uint()
            elif kind == 3:
                out["unwind_actions"].append(u.rva32())
    if tries:
        t = Cursor(pe, tries)
        n = t.uint()
        if n > 1024:
            raise ValueError("FH4 try map has %d entries" % n)
        out["tries"] = n
        for _ in range(n):
            t.uint(), t.uint(), t.uint()
            handlers = t.rva32()
            if not handlers:
                continue
            h = Cursor(pe, handlers)
            for _ in range(h.uint()):
                hh = h.byte()
                if hh & 1:
                    h.uint()
                if hh & 2:
                    h.rva32()
                if hh & 4:
                    h.uint()
                out["catch_funclets"].append(h.rva32())
                for _ in range((hh >> 4) & 3):
                    if hh & 8:
                        out["continuations"].append(h.rva32())
                    else:
                        out["continuations"].append(begin + h.uint())
    return out


def decode_gs(pe, rva):
    word = pe.u32(rva)
    out = {"gs_flags": word & 7, "cookie_offset": word & ~7}
    if word & 4:
        out["aligned"] = list(struct.unpack("<iI", pe.read(rva + 4, 8)))
    return out


def functions(pe):
    """One row per function whose primary (unchained) unwind record names a handler."""
    cache = {}
    for begin, end, unwind in pe.pdata:
        try:
            flags, handler_at = pe.primary_unwind(unwind)
        except (struct.error, TypeError):
            continue
        if flags & 4 or not flags & 3:
            continue
        handler = pe.u32(handler_at)
        if handler not in cache:
            cache[handler] = classify(pe, handler)
        what = cache[handler]
        row = {"begin": begin, "end": end, "unwind_flags": flags & 3, "handler": handler,
               "kind": what["kind"], "what": what["what"], "data": handler_at + 4}
        try:
            if what["kind"] == "c_scope":
                row["c"] = decode_c_scope(pe, handler_at + 4, begin, end)
            elif what["kind"] == "fh3":
                row["fh3"] = decode_fh3(pe, handler_at + 4)
            elif what["kind"] == "fh4":
                row["fh4"] = decode_fh4(pe, handler_at + 4, begin)
            if what["kind"] == "gs_check":
                row["gs"] = decode_gs(pe, handler_at + 4)
            elif what.get("gs"):
                row["gs"] = decode_gs(pe, (row.get("c") or row.get("fh3") or row.get("fh4"))["gs_rva"])
        except (ValueError, struct.error, TypeError, IndexError) as error:
            row["error"] = str(error)
        yield row


def targets_of(row):
    """The code addresses (RVAs) the language data names, by role."""
    out = {"except_targets": [], "filters": [], "finally": [], "unwind_actions": [],
           "catch_funclets": [], "continuations": []}
    for key in ("c", "fh3", "fh4"):
        for name, values in (row.get(key) or {}).items():
            if name in out:
                out[name] = sorted(set(values))
    return out


def survey(pe):
    rows = list(functions(pe))
    total = len(pe.pdata)
    print("runtime functions: %d; with a language handler: %d" % (total, len(rows)))
    by_handler = collections.OrderedDict()
    for row in rows:
        entry = by_handler.setdefault(row["handler"], {"n": 0, "what": row["what"], "kind": row["kind"],
                                                       "errors": 0, "rows": 0, "targets": collections.Counter()})
        entry["n"] += 1
        entry["errors"] += "error" in row
        for name, values in targets_of(row).items():
            entry["targets"][name] += len(values)
    print("\nfunctions  handler rva  kind          what it is")
    for handler, entry in sorted(by_handler.items(), key=lambda item: -item[1]["n"]):
        print("%9d  0x%08x  %-12s  %s" % (entry["n"], handler, entry["kind"], entry["what"]))
        named = ", ".join("%s %d" % item for item in sorted(entry["targets"].items()) if item[1])
        if named or entry["errors"]:
            print("%35s%s%s" % ("", named, "; undecodable %d" % entry["errors"] if entry["errors"] else ""))
    kinds = collections.Counter(row["kind"] + ("+gs" if "gs" in row and row["kind"] != "gs_check" else "")
                                for row in rows)
    print("\nfunctions per handler kind:", dict(sorted(kinds.items())))
    totals = collections.Counter()
    owners = collections.Counter()
    for row in rows:
        for name, values in targets_of(row).items():
            totals[name] += len(values)
            owners[name] += bool(values)
    print("language-data targets (distinct per function):", dict(sorted(totals.items())))
    print("functions naming at least one:", dict(sorted(owners.items())))
    print("C scope rows:", sum(row.get("c", {}).get("rows", 0) for row in rows),
          "FH3 states:", sum(row.get("fh3", {}).get("states", 0) for row in rows),
          "FH3 try blocks:", sum(row.get("fh3", {}).get("tries", 0) for row in rows),
          "FH4 try blocks:", sum(row.get("fh4", {}).get("tries", 0) for row in rows))
    print("undecodable language data:", sum("error" in row for row in rows))


def compare(pe, path):
    """zword rows: {"entry": va, "kind": str, "except_targets": [va], "terminations": [va],
    "unwind_actions": [va], "catch_funclets": [va], "continuations": [va], "error": str|null}"""
    base = pe.image_base
    zword = {}
    for line in open(path, encoding="utf-8"):
        if line.strip():
            row = json.loads(line)
            zword[row["entry"] - base] = row
    stats = collections.Counter()
    problems = []
    for row in functions(pe):
        begin = row["begin"]
        z = zword.get(begin)
        stats["functions with a handler"] += 1
        if z is None:
            stats["absent from the zword dump (not a sweep function)"] += 1
            continue
        mine = targets_of(row)
        expected_kind = {"c_scope": "c_scope", "fh3": "fh3", "fh4": "fh4", "gs_check": "gs_cookie_check"}.get(row["kind"])
        if z.get("error"):
            stats["zword: partial with reason"] += 1
            stats["  reason: " + z["error"]] += 1
            continue
        if z.get("kind") == "continue_search":
            # zword decoded the handler: every path returns 1 or fast-fails,
            # no cookie, no data. It makes no evidence record for the owner.
            stats["zword: continue-search-only handler, no evidence record"] += 1
            if row["kind"] != "unidentified":
                problems.append((begin, "script names it", row["what"]))
            continue
        zkind = z["kind"].replace("fh3_catch", "fh3")
        if expected_kind is None and "error" not in row:
            # The byte patterns of this script do not know the routine. Take
            # zword's kind and check that the data decodes to the same targets.
            stats["handler shape unknown to this script; data decoded as zword's kind"] += 1
            stats["  %s at 0x%x" % (zkind, row["handler"])] += 1
            try:
                data = row["data"]
                if zkind == "c_scope":
                    row["c"] = decode_c_scope(pe, data, begin, row["end"])
                elif zkind == "fh3":
                    row["fh3"] = decode_fh3(pe, data)
                elif zkind == "fh4":
                    row["fh4"] = decode_fh4(pe, data, begin)
                elif zkind == "gs_cookie_check":
                    decode_gs(pe, data)
            except (ValueError, struct.error, TypeError, IndexError) as error:
                row["error"] = str(error)
            mine = targets_of(row)
            expected_kind = zkind
        if "error" in row:
            stats["zword decoded, this script did not"] += 1
            problems.append((begin, "script: " + row["error"], z.get("kind")))
            continue
        if zkind != expected_kind:
            stats["kind differs"] += 1
            problems.append((begin, "kind", zkind, expected_kind))
            continue
        stats["kind agrees: " + expected_kind] += 1
        pairs = (
            ("except_targets", "except_targets"),
            ("finally", "terminations"),
            ("unwind_actions", "unwind_actions"),
            ("catch_funclets", "catch_funclets"),
            ("continuations", "continuations"),
        )
        for mine_key, z_key in pairs:
            want = set(mine[mine_key])
            have = {address - base for address in z.get(z_key, [])}
            stats["%s: script" % mine_key] += len(want)
            stats["%s: zword" % mine_key] += len(have)
            stats["%s: in both" % mine_key] += len(want & have)
            if want != have:
                stats["%s: functions that differ" % mine_key] += 1
                problems.append((begin, mine_key, sorted(want - have), sorted(have - want)))
    for key, value in stats.items():
        print("%8d  %s" % (value, key))
    print("\ndifferences: %d" % len(problems))
    for problem in problems[:40]:
        print("  0x%x %s" % (problem[0], " ".join(
            str([hex(v) for v in part]) if isinstance(part, list) else str(part) for part in problem[1:])))
    return len(problems)


def main():
    mode, path = sys.argv[1], sys.argv[2]
    pe = Pe(path)
    if mode == "survey":
        survey(pe)
    elif mode == "dump":
        with open(sys.argv[3], "w", encoding="utf-8") as out:
            for row in functions(pe):
                out.write(json.dumps(row, sort_keys=True) + "\n")
    elif mode == "compare":
        sys.exit(1 if compare(pe, sys.argv[3]) else 0)
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main()
