B=/root/zword-bench
bash /mnt/c/zb11-floor/ident.sh f89 $B/b11-floor-f89b8302/target/dist/zword > /dev/null 2>&1
bash /mnt/c/zb11-floor/expsweep.sh $B/b11-floor-f89b8302/target/dist/zword f89 | tail -8
cd /mnt/c/zb11-floor/res
for f in ident-int8rel-*.json; do n=${f#ident-int8rel-}; n=${n%.json}
  echo "$n $(python3 -c "import json,sys; print(*[json.load(open(p)).get('rows_sha256','?')[:12]+'/'+str(json.load(open(p)).get('peak_rss_kib')) for p in sys.argv[1:]])" ident-int8rel-$n.json ident-f89-$n.json)"
done
