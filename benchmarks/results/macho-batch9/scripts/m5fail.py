import json, sys, collections
R = "/root/zword-bench/results/"
for r in ("int7-fast-a95527c", "base-fast-e2ba425"):
    for sub in ("m5-native", "m5-native-seed20261120"):
        for b in sys.argv[1:]:
            d = json.load(open(f"{R}{r}/raw/{sub}/{b}.json"))
            fl = d["functions"]
            c = collections.Counter()
            for f in fl:
                z = f["tools"]["zword"]
                c["output"] += bool(z.get("output")); c["compiled"] += bool(z.get("compiled")); c["ran"] += bool(z.get("ran")); c["passed"] += bool(z.get("passed"))
                if z.get("output") and not z.get("compiled"):
                    print("   not compiled:", r, sub, b, f["address"], z.get("failure"), str(z.get("detail"))[:300])
            print(r, sub, b, dict(c), "tools summary", json.dumps(d.get("tools", {}).get("zword"))[:300])
