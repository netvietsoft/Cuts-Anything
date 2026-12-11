"""Compare zword's DWARF import with llvm-dwarfdump.

usage: compare_dwarf.py DUMP.txt EXPORT.json OUT.json

DUMP.txt is `llvm-dwarfdump --debug-info FILE`; EXPORT.json is
`zword annotations-export` after `zword types-load`. Reports agreement and
every difference for functions (entry, name), parameters (names, types) and
struct/union layouts (size, member names, offsets, bitfields).
"""
import json
import re
import sys
from collections import defaultdict

DIE = re.compile(r"^0x([0-9a-f]+):(\s+)(DW_TAG_\w+|NULL)")
ATTR = re.compile(r"^\s+(DW_AT_\w+)\s+\((.*)\)\s*$")


def parse_dump(path):
    dies = []
    stack = []
    for line in open(path, encoding="utf-8", errors="replace"):
        m = DIE.match(line)
        if m:
            indent = len(m.group(2))
            tag = m.group(3)
            while stack and stack[-1]["indent"] >= indent:
                stack.pop()
            if tag == "NULL":
                continue
            die = {"offset": int(m.group(1), 16), "tag": tag, "indent": indent,
                   "attrs": {}, "children": [], "parent": stack[-1] if stack else None}
            if stack:
                stack[-1]["children"].append(die)
            dies.append(die)
            stack.append(die)
            continue
        m = ATTR.match(line)
        if m and stack:
            stack[-1]["attrs"][m.group(1)] = m.group(2)
    return dies


def quoted(value):
    m = re.search(r'"(.*)"', value or "")
    return m.group(1) if m else None


def number(value):
    if value is None:
        return None
    m = re.match(r"\s*(0x[0-9a-f]+|-?\d+)", value)
    return int(m.group(1), 0) if m else None


def norm(text):
    if text is None:
        return None
    text = re.sub(r"\b(struct|union|enum|class)\s+", "", text)
    return re.sub(r"\s+", "", text)


def render(ty, decl=""):
    """C spelling of zword's structured type JSON, close to llvm-dwarfdump."""
    if ty == "void" or ty is None:
        return "void" + decl
    if "base" in ty:
        return ty["base"] + decl
    if "named" in ty:
        return ty["named"] + decl
    if "ptr" in ty:
        inner = ty["ptr"]
        star = "&" if ty.get("ref") else "*"
        if isinstance(inner, dict) and ("array" in inner or "fn" in inner):
            return render(inner, "(" + star + decl + ")")
        return render(inner, " " + star + decl.lstrip() if decl else " " + star)
    if "array" in ty:
        count = ty.get("count")
        return render(ty["array"], decl + "[" + ("" if count is None else str(count)) + "]")
    if "fn" in ty:
        fn = ty["fn"]
        params = ", ".join(render(p[1]) for p in fn.get("params", []))
        if fn.get("variadic"):
            params = params + ", ..." if params else "..."
        return render(fn["ret"], decl + "(" + params + ")")
    if "qual" in ty:
        prefix = ("const " if ty.get("const") else "") + ("volatile " if ty.get("volatile") else "")
        inner = ty["qual"]
        if isinstance(inner, dict) and "ptr" in inner:
            return render(inner, " " + prefix.strip() + decl)
        return prefix + render(inner, decl)
    if "unknown" in ty:
        return "__unknown" + decl
    return "?" + decl


def main(dump_path, export_path, out_path):
    dies = parse_dump(dump_path)
    by_offset = {d["offset"]: d for d in dies}
    # llvm-dwarfdump functions with code.
    ref_functions = {}
    for d in dies:
        if d["tag"] != "DW_TAG_subprogram" or "DW_AT_low_pc" not in d["attrs"]:
            continue
        low = number(d["attrs"]["DW_AT_low_pc"])
        name = quoted(d["attrs"].get("DW_AT_name"))
        origin = d
        for _ in range(8):
            ref = d["attrs"].get("DW_AT_specification") or d["attrs"].get("DW_AT_abstract_origin")
            if name or not ref:
                break
            target = by_offset.get(number(ref))
            if not target:
                break
            name = quoted(target["attrs"].get("DW_AT_name"))
            d = target
        params = []
        for child in origin["children"]:
            if child["tag"] == "DW_TAG_formal_parameter":
                params.append((quoted(child["attrs"].get("DW_AT_name")) or "",
                               quoted(child["attrs"].get("DW_AT_type"))))
        ref_functions[low] = {"name": name, "params": params,
                              "variadic": any(c["tag"] == "DW_TAG_unspecified_parameters" for c in origin["children"])}
    # llvm-dwarfdump named struct and union layouts.
    ref_types = {}
    for d in dies:
        if d["tag"] not in ("DW_TAG_structure_type", "DW_TAG_union_type"):
            continue
        name = quoted(d["attrs"].get("DW_AT_name"))
        if not name or "DW_AT_declaration" in d["attrs"]:
            continue
        members = []
        for child in d["children"]:
            if child["tag"] != "DW_TAG_member":
                continue
            a = child["attrs"]
            members.append({
                "name": quoted(a.get("DW_AT_name")) or "",
                "offset": number(a.get("DW_AT_data_member_location")) or 0,
                "bit_offset": number(a.get("DW_AT_data_bit_offset")),
                "bit_size": number(a.get("DW_AT_bit_size")),
            })
        kind = "struct" if d["tag"] == "DW_TAG_structure_type" else "union"
        ref_types.setdefault((kind, name), []).append({"size": number(d["attrs"].get("DW_AT_byte_size")), "members": members})

    export = json.load(open(export_path, encoding="utf-8"))
    entries = export["entries"]
    z_functions = {}
    z_types = {}
    for e in entries:
        kind, key, value = e["kind"], e["key"], e["value"]
        if kind == "type.function_signature" and value.get("source") == "debug_info":
            z_functions[int(key, 16)] = value
        if kind in ("type.struct", "type.union") and value.get("source") == "debug_info":
            z_types[(kind[5:], key)] = value

    report = {"functions": {}, "parameters": {}, "types": {}}
    # Functions.
    missing = [hex(a) for a in ref_functions if a not in z_functions]
    extra = [hex(a) for a in z_functions if a not in ref_functions]
    name_diff = []
    for a, ref in ref_functions.items():
        z = z_functions.get(a)
        if z and ref["name"] and z.get("name") != ref["name"]:
            name_diff.append({"address": hex(a), "dwarfdump": ref["name"], "zword": z.get("name")})
    report["functions"] = {
        "dwarfdump": len(ref_functions), "zword": len(z_functions),
        "same_entry": len(set(ref_functions) & set(z_functions)),
        "same_entry_and_name": len(set(ref_functions) & set(z_functions)) - len(name_diff),
        "missing_in_zword": missing[:50], "missing_count": len(missing),
        "extra_in_zword": extra[:50], "extra_count": len(extra),
        "name_differences": name_diff[:50], "name_difference_count": len(name_diff),
    }
    # Parameters.
    total = agree_names = agree_types = 0
    diffs = []
    for a, ref in ref_functions.items():
        z = z_functions.get(a)
        if not z:
            continue
        zp = [(p.get("name", ""), render(p["type"])) for p in z.get("params", [])]
        total += 1
        names_ok = [p[0] for p in ref["params"]] == [p[0] for p in zp]
        types_ok = len(zp) == len(ref["params"]) and all(
            norm(r[1]) == norm(t[1]) for r, t in zip(ref["params"], zp))
        agree_names += names_ok
        agree_types += types_ok
        if not (names_ok and types_ok) and len(diffs) < 60:
            diffs.append({"address": hex(a), "function": ref["name"],
                          "dwarfdump": ref["params"], "zword": zp})
    report["parameters"] = {"functions_compared": total, "names_agree": agree_names,
                            "types_agree": agree_types, "differences": diffs}
    # Types.
    compared = agree = 0
    tdiffs = []
    absent = []
    for key, variants in ref_types.items():
        z = None
        for suffix in [""] + ["#%d" % i for i in range(2, 65)]:
            candidate = z_types.get((key[0], key[1] + suffix))
            if candidate is None:
                break
            for v in variants:
                zm = [(f["name"], f["offset"], tuple(f["bits"]) if f.get("bits") else None) for f in candidate.get("fields", [])]
                rm = []
                for m in v["members"]:
                    if m["bit_size"] is not None:
                        bit = m["bit_offset"] if m["bit_offset"] is not None else 0
                        rm.append((m["name"], m["bit_size"], bit))
                    else:
                        rm.append((m["name"], m["offset"], None))
                zcmp = []
                for f in candidate.get("fields", []):
                    if f.get("bits"):
                        zcmp.append((f["name"], f["bits"][1], f["offset"] * 8 + f["bits"][0]))
                    else:
                        zcmp.append((f["name"], f["offset"], None))
                if candidate.get("size") == v["size"] and zcmp == rm:
                    z = candidate
                    break
            if z:
                break
        compared += 1
        if z:
            agree += 1
        else:
            first = z_types.get(key)
            if first is None:
                absent.append("%s %s" % key)
            elif len(tdiffs) < 40:
                tdiffs.append({"type": "%s %s" % key, "dwarfdump": variants[0],
                               "zword": {"size": first.get("size"), "fields": first.get("fields")}})
    report["types"] = {"named_struct_union_definitions": compared, "agree": agree,
                       "absent_in_zword": absent[:50], "absent_count": len(absent),
                       "differences": tdiffs}
    json.dump(report, open(out_path, "w"), indent=1)
    print(json.dumps({k: {kk: vv for kk, vv in v.items() if not isinstance(vv, list)} for k, v in report.items()}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:4])
